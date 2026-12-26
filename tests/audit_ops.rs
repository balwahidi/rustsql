//! Audit regressions for operations: dump and import, startup checks, shutdown, logging,
//! page checksums, WAL archive verification, spill cleanup and AUTO_INCREMENT after a restart.

use std::fs;
use std::io::{BufRead, BufReader, Read};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use rustsql::protocol::{
    AUTH_PLUGIN_CACHING_SHA2_PASSWORD, CLIENT_DEPRECATE_EOF, CLIENT_LONG_FLAG,
    CLIENT_LONG_PASSWORD, CLIENT_PLUGIN_AUTH, CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA,
    CLIENT_PROTOCOL_41, CLIENT_SECURE_CONNECTION, CLIENT_TRANSACTIONS, COM_QUERY,
    compute_caching_sha2_scramble, read_packet, write_packet,
};
use rustsql::storage::PersistentStoreConfig;
use rustsql::{
    Catalog, PitrRestoreOptions, QueryOutput, Session, SessionConfig,
    backup_data_dir_with_wal_archive, export_logical_sql_from_dir, import_logical_sql,
    restore_backup_pitr, verify_wal_archive_dir,
};

// ============================================================================
// Temporary directories and in-process sessions
// ============================================================================

static SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "rustsql_audit_ops_{tag}_{}_{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run(session: &mut Session, sql: &str) {
    if let Err(err) = session.execute_one(sql) {
        panic!("{sql}\n  -> {err}");
    }
}

fn rows(session: &mut Session, sql: &str) -> Vec<String> {
    match session.execute_one(sql) {
        Ok(QueryOutput::Rows { rows, .. }) => rows.iter().map(|r| format!("{r:?}")).collect(),
        other => panic!("{sql}\n  -> {other:?}"),
    }
}

/// Dumps `source`, imports the dump into an empty directory and checks that every query gives the
/// same rows there. Returns the dump text.
fn dump_and_import(tmp: &TempDir, source: &Path, queries: &[&str]) -> String {
    let dump = export_logical_sql_from_dir(source).unwrap();
    let target = tmp.join("imported");
    {
        let mut session = Session::open(&target).unwrap();
        if let Err(err) = import_logical_sql(&mut session, &dump) {
            panic!("import failed: {err}\n{dump}");
        }
    }
    let mut a = Session::open(source).unwrap();
    let mut b = Session::open(&target).unwrap();
    for sql in queries {
        assert_eq!(rows(&mut a, sql), rows(&mut b, sql), "{sql}\n{dump}");
    }
    dump
}

// ============================================================================
// A real server process and a minimal wire client
// ============================================================================

const BIN: &str = env!("CARGO_BIN_EXE_rustsql");
const PW: &str = "pw";

struct Server {
    child: Child,
    port: u16,
}

impl Server {
    fn start(data: &Path) -> Self {
        Self::start_with(data, |_| {})
    }

    fn start_with(data: &Path, configure: impl FnOnce(&mut Command)) -> Self {
        let mut command = Command::new(BIN);
        command
            .args([
                "serve",
                "--port",
                "0",
                "--user",
                "root",
                "--database",
                "app",
            ])
            .arg("--data-dir")
            .arg(data)
            .env("RUSTSQL_PASSWORD", PW)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        configure(&mut command);
        let mut child = command.spawn().unwrap();
        let mut ready = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut ready)
            .unwrap();
        let port = ready
            .split_once("\"port\":")
            .and_then(|(_, rest)| rest.split([',', '}']).next())
            .and_then(|port| port.parse().ok())
            .unwrap_or_else(|| panic!("no port in ready line: {ready:?}"));
        Self { child, port }
    }

    /// A server whose temporary directory is `temp`.
    fn start_in_temp(data: &Path, temp: &Path) -> Self {
        Self::start_with(data, |command| {
            for name in ["TMP", "TEMP", "TMPDIR"] {
                command.env(name, temp);
            }
        })
    }

    fn connect(&self) -> Client {
        Client::connect(self.port)
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[derive(Debug)]
struct Client(TcpStream);

fn error_of(packet: &[u8]) -> (u16, String) {
    let errno = u16::from_le_bytes([packet[1], packet[2]]);
    (errno, String::from_utf8_lossy(&packet[9..]).into_owned())
}

impl Client {
    fn connect(port: u16) -> Self {
        Self::connect_as(port, "root")
    }

    fn connect_as(port: u16, user: &str) -> Self {
        Self::try_connect(port, user, PW).expect("sign in")
    }

    fn try_connect(port: u16, user: &str, password: &str) -> Result<Self, (u16, String)> {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        stream.set_nodelay(true).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(60)))
            .unwrap();
        let (_, greeting) = read_packet(&mut stream, 1 << 24).unwrap().unwrap();
        let nul = greeting[1..].iter().position(|&b| b == 0).unwrap();
        let mut pos = 1 + nul + 1 + 4;
        let mut nonce = greeting[pos..pos + 8].to_vec();
        pos += 8 + 1 + 2 + 1 + 2 + 2 + 1 + 10;
        nonce.extend_from_slice(&greeting[pos..pos + 12]);
        let scramble = compute_caching_sha2_scramble(password, &nonce[..20].try_into().unwrap());
        let caps = CLIENT_LONG_PASSWORD
            | CLIENT_LONG_FLAG
            | CLIENT_PROTOCOL_41
            | CLIENT_TRANSACTIONS
            | CLIENT_SECURE_CONNECTION
            | CLIENT_PLUGIN_AUTH
            | CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA
            | CLIENT_DEPRECATE_EOF;
        let mut packet = Vec::new();
        packet.extend_from_slice(&caps.to_le_bytes());
        packet.extend_from_slice(&(1u32 << 24).to_le_bytes());
        packet.push(45);
        packet.extend_from_slice(&[0u8; 23]);
        packet.extend_from_slice(user.as_bytes());
        packet.push(0);
        packet.push(scramble.len() as u8);
        packet.extend_from_slice(&scramble);
        packet.extend_from_slice(AUTH_PLUGIN_CACHING_SHA2_PASSWORD.as_bytes());
        packet.push(0);
        write_packet(&mut stream, 1, &packet).unwrap();
        loop {
            let (_, reply) = read_packet(&mut stream, 1 << 24).unwrap().unwrap();
            match reply.first() {
                Some(0x00) => return Ok(Self(stream)),
                Some(0x01) => continue,
                _ => return Err(error_of(&reply)),
            }
        }
    }

    /// Sends one command and returns the first packet of the reply, or the server's error.
    fn command(&mut self, command: u8, body: &[u8]) -> Result<Vec<u8>, (u16, String)> {
        let mut request = vec![command];
        request.extend_from_slice(body);
        write_packet(&mut self.0, 0, &request).map_err(|e| (0, e.to_string()))?;
        let (_, reply) = read_packet(&mut self.0, 1 << 24)
            .map_err(|e| (0, format!("{e:?}")))?
            .ok_or_else(|| (0, "connection closed".to_owned()))?;
        if reply[0] == 0xFF {
            return Err(error_of(&reply));
        }
        Ok(reply)
    }

    /// Runs a `SELECT` and reads the whole result, counting its rows.
    fn select(&mut self, sql: &str) -> Result<usize, (u16, String)> {
        let first = self.command(COM_QUERY, sql.as_bytes())?;
        let mut left = usize::from(first[0]);
        let mut count = 0;
        loop {
            let (_, packet) = read_packet(&mut self.0, 1 << 24)
                .map_err(|e| (0, format!("{e:?}")))?
                .ok_or_else(|| (0, "connection closed".to_owned()))?;
            match packet[0] {
                0xFF => return Err(error_of(&packet)),
                _ if left > 0 => left -= 1,
                0xFE => return Ok(count),
                _ => count += 1,
            }
        }
    }

    /// Runs a statement that returns no rows.
    fn query_bytes(&mut self, sql: &[u8]) -> Result<(), (u16, String)> {
        let reply = self.command(COM_QUERY, sql)?;
        assert_eq!(reply[0], 0x00, "statement returned rows");
        Ok(())
    }
}

// ============================================================================
// 1. Dumps of self-referencing tables and foreign key cycles
// ============================================================================

#[test]
fn dump_of_self_referencing_and_cyclic_foreign_keys_imports() {
    let tmp = TempDir::new("fk");
    let source = tmp.join("source");
    {
        let mut s = Session::open(&source).unwrap();
        for sql in [
            // A child row with a smaller key than its parent: any key order is wrong.
            "CREATE TABLE tree (id INT PRIMARY KEY, parent_id INT, FOREIGN KEY (parent_id) REFERENCES tree(id))",
            "INSERT INTO tree VALUES (3, NULL)",
            "INSERT INTO tree VALUES (2, 3)",
            "INSERT INTO tree VALUES (1, 2)",
            // Self reference to a unique key that is not the primary key.
            "CREATE TABLE code (id INT PRIMARY KEY, code INT NOT NULL, up INT, UNIQUE KEY uq (code), \
             FOREIGN KEY (up) REFERENCES code(code))",
            "INSERT INTO code VALUES (2, 20, NULL)",
            "INSERT INTO code VALUES (1, 10, 20)",
            // A cycle between two tables, with rows that point at each other.
            "CREATE TABLE cyc_a (id INT PRIMARY KEY, b_id INT)",
            "CREATE TABLE cyc_b (id INT PRIMARY KEY, a_id INT, FOREIGN KEY (a_id) REFERENCES cyc_a(id))",
            "ALTER TABLE cyc_a ADD CONSTRAINT fk_a_b FOREIGN KEY (b_id) REFERENCES cyc_b(id) ON DELETE SET NULL",
            "INSERT INTO cyc_a VALUES (1, NULL)",
            "INSERT INTO cyc_b VALUES (1, 1)",
            "UPDATE cyc_a SET b_id = 1",
            // A cycle across two databases.
            "CREATE DATABASE other",
            "CREATE TABLE other.peer (id INT PRIMARY KEY, x INT)",
            "CREATE TABLE home (id INT PRIMARY KEY, peer INT, FOREIGN KEY (peer) REFERENCES other.peer(id))",
            "ALTER TABLE other.peer ADD CONSTRAINT fk_back FOREIGN KEY (x) REFERENCES `default`.home(id)",
            "INSERT INTO other.peer VALUES (7, NULL)",
            "INSERT INTO home VALUES (1, 7)",
            "UPDATE other.peer SET x = 1",
        ] {
            run(&mut s, sql);
        }
    }
    let dump = dump_and_import(
        &tmp,
        &source,
        &[
            "SELECT * FROM tree ORDER BY id",
            "SELECT * FROM code ORDER BY id",
            "SELECT * FROM cyc_a",
            "SELECT * FROM cyc_b",
            "SELECT * FROM home",
            "SELECT * FROM other.peer",
            "SHOW CREATE TABLE tree",
            "SHOW CREATE TABLE cyc_a",
            "SHOW CREATE TABLE other.peer",
        ],
    );
    assert!(dump.contains("FOREIGN_KEY_CHECKS=0"), "{dump}");

    // The import leaves foreign key checks on for its caller, and the constraints hold.
    let mut b = Session::open(tmp.join("imported")).unwrap();
    for sql in [
        "INSERT INTO tree VALUES (9, 99)",
        "INSERT INTO cyc_a VALUES (2, 99)",
        "DELETE FROM other.peer",
    ] {
        assert!(b.execute_one(sql).is_err(), "{sql}");
    }
}

// ============================================================================
// 2. `import` and `mysql < file` accept what mysqldump writes
// ============================================================================

const MYSQLDUMP: &str = r####"-- MySQL dump 10.13  Distrib 8.4.9, for Win64 (x86_64)
--
-- ------------------------------------------------------
-- Server version	8.4.9

/*!40101 SET @OLD_CHARACTER_SET_CLIENT=@@CHARACTER_SET_CLIENT */;
/*!40101 SET @OLD_CHARACTER_SET_RESULTS=@@CHARACTER_SET_RESULTS */;
/*!40101 SET @OLD_COLLATION_CONNECTION=@@COLLATION_CONNECTION */;
/*!50503 SET NAMES utf8mb4 */;
/*!40103 SET @OLD_TIME_ZONE=@@TIME_ZONE */;
/*!40103 SET TIME_ZONE='+00:00' */;
/*!40014 SET @OLD_UNIQUE_CHECKS=@@UNIQUE_CHECKS, UNIQUE_CHECKS=0 */;
/*!40014 SET @OLD_FOREIGN_KEY_CHECKS=@@FOREIGN_KEY_CHECKS, FOREIGN_KEY_CHECKS=0 */;
/*!40101 SET @OLD_SQL_MODE=@@SQL_MODE, SQL_MODE='NO_AUTO_VALUE_ON_ZERO' */;
/*!40111 SET @OLD_SQL_NOTES=@@SQL_NOTES, SQL_NOTES=0 */;

--
-- Current Database: `ops_fix`
--

CREATE DATABASE /*!32312 IF NOT EXISTS*/ `ops_fix` /*!40100 DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci */ /*!80016 DEFAULT ENCRYPTION='N' */;

USE `ops_fix`;

--
-- Table structure for table `a_first`
--

DROP TABLE IF EXISTS `a_first`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `a_first` (
  `id` int NOT NULL,
  `z_id` int DEFAULT NULL,
  PRIMARY KEY (`id`),
  KEY `z_id` (`z_id`),
  CONSTRAINT `fk_a_z` FOREIGN KEY (`z_id`) REFERENCES `z_last` (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `a_first`
--

LOCK TABLES `a_first` WRITE;
/*!40000 ALTER TABLE `a_first` DISABLE KEYS */;
INSERT INTO `a_first` VALUES (1,1);
/*!40000 ALTER TABLE `a_first` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Temporary view structure for view `a_on_view`
--

DROP TABLE IF EXISTS `a_on_view`;
/*!50001 DROP VIEW IF EXISTS `a_on_view`*/;
SET @saved_cs_client     = @@character_set_client;
/*!50503 SET character_set_client = utf8mb4 */;
/*!50001 CREATE VIEW `a_on_view` AS SELECT 
 1 AS `id`*/;
SET character_set_client = @saved_cs_client;

--
-- Table structure for table `customers`
--

DROP TABLE IF EXISTS `customers`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `customers` (
  `id` int NOT NULL AUTO_INCREMENT COMMENT 'surrogate key',
  `email` varchar(120) NOT NULL,
  `name` varchar(80) DEFAULT NULL,
  `notes` text,
  `pic` blob,
  `vbin` varbinary(40) DEFAULT NULL,
  `bits` bit(12) DEFAULT b'0',
  `kind` enum('a','b','it''s') DEFAULT 'a',
  `doc` json DEFAULT NULL,
  `score` double DEFAULT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_email` (`email`),
  KEY `idx_name` (`name`) USING BTREE COMMENT 'by name',
  KEY `idx_desc` (`kind` DESC,`name`) /*!80000 INVISIBLE */,
  CONSTRAINT `chk_email` CHECK (((`email` <> _utf8mb4'') and (char_length(`email`) > 2)))
) ENGINE=InnoDB AUTO_INCREMENT=7 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci STATS_PERSISTENT=1 ROW_FORMAT=COMPACT COMMENT='customer table';
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `customers`
--

LOCK TABLES `customers` WRITE;
/*!40000 ALTER TABLE `customers` DISABLE KEYS */;
INSERT INTO `customers` VALUES (1,'a@x.io','Ann','line1\nline2 \'q\' \\ back ; -- /* x */',_binary '@B0@',_binary '@B1@',_binary '@B2@','it\'s','{\"a\": [1, 2]}',1.5),(2,'b@x.io',NULL,NULL,NULL,NULL,NULL,NULL,NULL,-0.000001),(3,'c@x.io','Zoë 😀','','','',_binary '@B3@','b','[]',2);
/*!40000 ALTER TABLE `customers` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `tree`
--

DROP TABLE IF EXISTS `tree`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `tree` (
  `id` int NOT NULL,
  `parent_id` int DEFAULT NULL,
  PRIMARY KEY (`id`),
  KEY `parent_id` (`parent_id`),
  CONSTRAINT `fk_tree` FOREIGN KEY (`parent_id`) REFERENCES `tree` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `tree`
--

LOCK TABLES `tree` WRITE;
/*!40000 ALTER TABLE `tree` DISABLE KEYS */;
INSERT INTO `tree` VALUES (3,NULL),(1,2),(2,3);
/*!40000 ALTER TABLE `tree` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Temporary view structure for view `v_names`
--

DROP TABLE IF EXISTS `v_names`;
/*!50001 DROP VIEW IF EXISTS `v_names`*/;
SET @saved_cs_client     = @@character_set_client;
/*!50503 SET character_set_client = utf8mb4 */;
/*!50001 CREATE VIEW `v_names` AS SELECT 
 1 AS `id`,
 1 AS `name`*/;
SET character_set_client = @saved_cs_client;

--
-- Table structure for table `z_last`
--

DROP TABLE IF EXISTS `z_last`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `z_last` (
  `id` int NOT NULL,
  `a_id` int DEFAULT NULL,
  PRIMARY KEY (`id`),
  KEY `a_id` (`a_id`),
  CONSTRAINT `fk_z_a` FOREIGN KEY (`a_id`) REFERENCES `a_first` (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `z_last`
--

LOCK TABLES `z_last` WRITE;
/*!40000 ALTER TABLE `z_last` DISABLE KEYS */;
INSERT INTO `z_last` VALUES (1,1);
/*!40000 ALTER TABLE `z_last` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Current Database: `ops_fix`
--

USE `ops_fix`;

--
-- Final view structure for view `a_on_view`
--

/*!50001 DROP VIEW IF EXISTS `a_on_view`*/;
/*!50001 SET @saved_cs_client          = @@character_set_client */;
/*!50001 SET @saved_cs_results         = @@character_set_results */;
/*!50001 SET @saved_col_connection     = @@collation_connection */;
/*!50001 SET character_set_client      = utf8mb4 */;
/*!50001 SET character_set_results     = utf8mb4 */;
/*!50001 SET collation_connection      = utf8mb4_0900_ai_ci */;
/*!50001 CREATE ALGORITHM=UNDEFINED */
/*!50013 DEFINER=`root`@`localhost` SQL SECURITY DEFINER */
/*!50001 VIEW `a_on_view` AS select `v_names`.`id` AS `id` from `v_names` */;
/*!50001 SET character_set_client      = @saved_cs_client */;
/*!50001 SET character_set_results     = @saved_cs_results */;
/*!50001 SET collation_connection      = @saved_col_connection */;

--
-- Final view structure for view `v_names`
--

/*!50001 DROP VIEW IF EXISTS `v_names`*/;
/*!50001 SET @saved_cs_client          = @@character_set_client */;
/*!50001 SET @saved_cs_results         = @@character_set_results */;
/*!50001 SET @saved_col_connection     = @@collation_connection */;
/*!50001 SET character_set_client      = utf8mb4 */;
/*!50001 SET character_set_results     = utf8mb4 */;
/*!50001 SET collation_connection      = utf8mb4_0900_ai_ci */;
/*!50001 CREATE ALGORITHM=UNDEFINED */
/*!50013 DEFINER=`root`@`localhost` SQL SECURITY DEFINER */
/*!50001 VIEW `v_names` AS select `c`.`id` AS `id`,`c`.`name` AS `name` from `customers` `c` where (`c`.`id` > 0) */;
/*!50001 SET character_set_client      = @saved_cs_client */;
/*!50001 SET character_set_results     = @saved_cs_results */;
/*!50001 SET collation_connection      = @saved_col_connection */;
/*!40103 SET TIME_ZONE=@OLD_TIME_ZONE */;

/*!40101 SET SQL_MODE=@OLD_SQL_MODE */;
/*!40014 SET FOREIGN_KEY_CHECKS=@OLD_FOREIGN_KEY_CHECKS */;
/*!40014 SET UNIQUE_CHECKS=@OLD_UNIQUE_CHECKS */;
/*!40101 SET CHARACTER_SET_CLIENT=@OLD_CHARACTER_SET_CLIENT */;
/*!40101 SET CHARACTER_SET_RESULTS=@OLD_CHARACTER_SET_RESULTS */;
/*!40101 SET COLLATION_CONNECTION=@OLD_COLLATION_CONNECTION */;
/*!40111 SET SQL_NOTES=@OLD_SQL_NOTES */;

"####;

/// The bytes of the `_binary` literals, escaped as `mysqldump` wrote them.
const MYSQLDUMP_BINARY: [&[u8]; 4] = [
    b"\x5c\x30\xff\x10\x20\x7f\x80\x61\x5c\x27\x5c\x5c\x5c\x22\x5c\x6e\x5c\x72\x5c\x5a",
    b"\xde\xad\xbe\x5c\xef\x5c\x30",
    b"\x5c\x6e\xaa",
    b"\x5c\x30\x5c\x30",
];

/// The dump as the file on disk: the placeholders replaced by the raw bytes.
fn mysqldump_file() -> Vec<u8> {
    let mut out = MYSQLDUMP.as_bytes().to_vec();
    for (i, bytes) in MYSQLDUMP_BINARY.iter().enumerate() {
        let name = format!("@B{i}@").into_bytes();
        let at = out.windows(name.len()).position(|w| w == name).unwrap();
        out.splice(at..at + name.len(), bytes.iter().copied());
    }
    out
}

/// Checks the imported data against what MySQL 8.4.9 returns for the database that was dumped.
fn assert_mysqldump_data(session: &mut Session) {
    let customers = rows(
        session,
        "SELECT CONCAT_WS('|', id, email, IFNULL(name, '-'), IFNULL(notes, '-'), \
         IFNULL(HEX(pic), '-'), IFNULL(HEX(vbin), '-'), IFNULL(HEX(bits), '-'), \
         IFNULL(kind, '-'), IFNULL(doc, '-')) FROM customers ORDER BY id",
    );
    let text = |s: &str| format!("{:?}", [rustsql::Value::Text(s.to_owned())]);
    assert_eq!(
        customers,
        [
            text(
                "1|a@x.io|Ann|line1\nline2 'q' \\ back ; -- /* x */|00FF10207F8061275C220A0D1A|DEADBEEF00|AAA|it's|{\"a\": [1, 2]}"
            ),
            text("2|b@x.io|-|-|-|-|-|-|-"),
            text("3|c@x.io|Zo\u{eb} \u{1f600}||||0|b|[]"),
        ]
    );
    for (sql, expected) in [
        ("SELECT COUNT(*) FROM tree WHERE id + 1 = parent_id", 2),
        (
            "SELECT COUNT(*) FROM a_first a JOIN z_last z ON z.id = a.z_id",
            1,
        ),
        ("SELECT COUNT(*) FROM v_names", 3),
        ("SELECT COUNT(*) FROM a_on_view", 3),
    ] {
        assert_eq!(
            rows(session, sql),
            [format!("{:?}", [rustsql::Value::BigInt(expected)])],
            "{sql}"
        );
    }
    // Foreign keys are enforced again, and the counter continues where it was.
    assert!(
        session
            .execute_one("INSERT INTO tree VALUES (9, 99)")
            .is_err()
    );
    run(session, "INSERT INTO customers (email) VALUES ('d@x.io')");
    assert_eq!(
        rows(session, "SELECT id FROM customers WHERE email = 'd@x.io'"),
        [format!("{:?}", [rustsql::Value::Int(7)])]
    );
}

#[test]
fn import_accepts_a_mysqldump_file() {
    let tmp = TempDir::new("mysqldump");
    let file = tmp.join("dump.sql");
    // Windows line ends, as mysqldump writes them there.
    let mut bytes = Vec::new();
    for &b in &mysqldump_file() {
        if b == b'\n' {
            bytes.push(b'\r');
        }
        bytes.push(b);
    }
    fs::write(&file, &bytes).unwrap();
    let data = tmp.join("data");
    let data_arg = data.to_str().unwrap();
    let file_arg = file.to_str().unwrap();
    for args in [
        &[
            "import",
            "--data-dir",
            data_arg,
            "--input",
            file_arg,
            "--check-only",
        ][..],
        &["import", "--data-dir", data_arg, "--input", file_arg],
        // A second run replaces the tables and views of the first, as it does in MySQL.
        &["import", "--data-dir", data_arg, "--input", file_arg],
    ] {
        let out = Command::new(BIN).args(args).output().unwrap();
        assert!(
            out.status.success(),
            "{args:?}\n{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let mut session = Session::open(&data).unwrap();
    run(&mut session, "USE ops_fix");
    assert_mysqldump_data(&mut session);
}

#[test]
fn mysql_client_reads_a_mysqldump_file_into_the_server() {
    let tmp = TempDir::new("client");
    let data = tmp.join("data");
    {
        let server = Server::start(&data);
        let mut client = server.connect();
        // The mysql client sends one statement per packet, without the `;`.
        let file = mysqldump_file();
        let mut rest = file.as_slice();
        while let Some(end) = statement_end(rest) {
            let statement = rest[..end].trim_ascii();
            rest = &rest[end + 1..];
            let code: Vec<&[u8]> = statement
                .split(|&b| b == b'\n')
                .filter(|line| !line.is_empty() && !line.starts_with(b"--"))
                .collect();
            if !code.is_empty() {
                client
                    .query_bytes(&code.join(&b'\n'))
                    .unwrap_or_else(|e| panic!("{e:?}\n{}", String::from_utf8_lossy(statement)));
            }
        }
    }
    let mut session = Session::open(&data).unwrap();
    run(&mut session, "USE ops_fix");
    assert_mysqldump_data(&mut session);
}

/// Index of the `;` that ends the next statement: the first one outside quotes and comments.
fn statement_end(sql: &[u8]) -> Option<usize> {
    let mut i = 0;
    while i < sql.len() {
        match sql[i] {
            quote @ (b'\'' | b'"' | b'`') => {
                i += 1;
                while i < sql.len() && sql[i] != quote {
                    i += if sql[i] == b'\\' { 2 } else { 1 };
                }
            }
            b'-' if sql.get(i + 1) == Some(&b'-') => {
                while i < sql.len() && sql[i] != b'\n' {
                    i += 1;
                }
            }
            b';' => return Some(i),
            _ => {}
        }
        i += 1;
    }
    None
}

#[test]
fn import_reports_what_it_cannot_load() {
    // As mysqldump writes a trigger.
    let trigger = "CREATE TABLE t (id INT PRIMARY KEY);\n\
        DELIMITER ;;\n\
        /*!50003 CREATE*/ /*!50017 DEFINER=`root`@`localhost`*/ /*!50003 TRIGGER `trg` \
        BEFORE INSERT ON `t` FOR EACH ROW BEGIN SET @a = 1; SET @b = 2; END */;;\n\
        DELIMITER ;\n";
    let mut session = Session::new();
    import_logical_sql(&mut session, trigger).unwrap();
    assert!(session.execute_one("INSERT INTO t VALUES (1)").is_ok());

    for (sql, what) in [
        ("CREATE DATABASE d DEFAULT ENCRYPTION='Y'", "Encryption"),
        (
            "CREATE DEFINER=`root`@`localhost` PROCEDURE p() SELECT 1",
            "Stored routines",
        ),
        (
            "CREATE FUNCTION f() RETURNS INT RETURN 1",
            "Stored routines",
        ),
        (
            "CREATE EVENT e ON SCHEDULE EVERY 1 DAY DO SELECT 1",
            "Stored routines",
        ),
    ] {
        let err = Session::new().execute_one(sql).unwrap_err();
        assert_eq!(err.errno, 1235, "{sql}: {err}");
        assert!(err.message.contains(what), "{sql}: {err}");
    }
    let report = rustsql::check_import_sql(
        "-- one\nCREATE TABLE a (id INT);\n\n--\n-- two\n--\nCREATE DATABASE b DEFAULT ENCRYPTION='Y';\n",
    );
    assert!(report.syntax_errors[0].contains("(line 7)"), "{report}");
}

#[test]
fn settings_of_dump_files_keep_strict_mode() {
    let mut s = Session::new();
    for sql in [
        "SET @OLD_SQL_MODE=@@SQL_MODE, SQL_MODE='NO_AUTO_VALUE_ON_ZERO'",
        "SET @MYSQLDUMP_TEMP_LOG_BIN = @@SESSION.SQL_LOG_BIN",
        "SET @@SESSION.SQL_LOG_BIN= 0",
        "SET @@GLOBAL.GTID_PURGED=/*!80000 '+'*/ '952aff20-ff0c-11f1-9ca1-00155dd1c001:1-48'",
        "SET character_set_client = cp850, character_set_results = cp850, \
         collation_connection = cp850_general_ci",
        "CREATE TABLE t (id INT PRIMARY KEY, s VARCHAR(3))",
    ] {
        run(&mut s, sql);
    }
    // The dump's mode has no strictness, as in MySQL; restoring the old one brings it back.
    assert!(!rows(&mut s, "SELECT @@sql_mode")[0].contains("STRICT_ALL_TABLES"));
    run(&mut s, "SET SQL_MODE=@OLD_SQL_MODE");
    assert_eq!(
        s.execute_one("INSERT INTO t VALUES (1, 'long')")
            .unwrap_err()
            .errno,
        1406
    );
    assert!(rows(&mut s, "SELECT @@sql_mode")[0].contains("STRICT_ALL_TABLES"));
    assert!(rows(&mut s, "SELECT @@character_set_client")[0].contains("utf8mb4"));
    assert_eq!(
        s.execute_one("SET sql_mode = 'BOGUS'").unwrap_err().errno,
        1231
    );
    assert_eq!(s.execute_one("SET NAMES klingon").unwrap_err().errno, 1115);

    // MySQL keeps the view and notes that there is no such table.
    run(&mut s, "CREATE VIEW v AS SELECT id FROM t");
    run(&mut s, "DROP TABLE IF EXISTS v");
    assert!(rows(&mut s, "SHOW WARNINGS")[0].contains("1051"));
    assert!(s.execute_one("SELECT * FROM v").is_ok());
    assert_eq!(s.execute_one("DROP TABLE v").unwrap_err().errno, 1347);
}

// ============================================================================
// 3. Comments inside stored expressions and views
// ============================================================================

#[test]
fn comments_in_checks_and_views_do_not_break_the_dump() {
    let tmp = TempDir::new("comments");
    let source = tmp.join("source");
    {
        let mut s = Session::open(&source).unwrap();
        for sql in [
            "CREATE TABLE t (id INT PRIMARY KEY, a INT CHECK (a > 0 -- positive\n), b INT, \
             CONSTRAINT c2 CHECK (b <> 5 # not five\n AND b /* ) ; -- */ < 9 /* end */), \
             CONSTRAINT c3 CHECK (b /*!80000 >= */ 1 AND CONCAT('-- not', '# a', '/*comment*/') <> ''))",
            "INSERT INTO t VALUES (1, 1, 1)",
            "CREATE VIEW v1 AS SELECT id FROM t -- the ids",
            "CREATE VIEW v2 AS SELECT a FROM t # the values",
            "CREATE VIEW v3 AS SELECT b FROM t WHERE b > 0 -- checked\nWITH CHECK OPTION",
        ] {
            run(&mut s, sql);
        }
    }
    dump_and_import(
        &tmp,
        &source,
        &[
            "SELECT * FROM t",
            "SELECT * FROM v1",
            "SELECT * FROM v2",
            "SELECT * FROM v3",
            "SHOW CREATE TABLE t",
        ],
    );
    let mut s = Session::open(tmp.join("imported")).unwrap();
    for sql in [
        "INSERT INTO t VALUES (2, 0, 1)",
        "INSERT INTO t VALUES (2, 1, 5)",
        "INSERT INTO t VALUES (2, 1, 9)",
        "INSERT INTO t VALUES (2, 1, 0)",
    ] {
        assert_eq!(s.execute_one(sql).unwrap_err().errno, 3819, "{sql}");
    }
}

// ============================================================================
// 4. `import` commits in batches and still leaves everything before a failure
// ============================================================================

fn commits(session: &Session) -> u64 {
    session.with_catalog(|c| c.persistent_store().unwrap().wal_metrics().commits)
}

#[test]
fn import_commits_inserts_in_batches() {
    let tmp = TempDir::new("batch");
    let mut session = Session::open(tmp.join("data")).unwrap();
    run(
        &mut session,
        "CREATE TABLE t (id INT PRIMARY KEY, v VARCHAR(20))",
    );
    let inserts = |ids: std::ops::Range<u32>| -> String {
        ids.map(|id| format!("INSERT INTO t VALUES ({id}, 'row');\n"))
            .collect()
    };

    let before = commits(&session);
    let report = import_logical_sql(&mut session, &inserts(0..2500)).unwrap();
    assert_eq!(report.rows_inserted, 2500);
    assert!(
        commits(&session) - before <= 3,
        "{} commits for 2500 rows",
        commits(&session) - before
    );

    // A failing statement leaves all the statements before it, as committing each one did.
    let script = inserts(3000..3010)
        + "INSERT INTO t VALUES (3010, 'a'), (5, 'b');\n"
        + &inserts(3020..3030);
    let err = import_logical_sql(&mut session, &script).unwrap_err();
    assert_eq!(err.errno, 1062, "{err}");
    assert!(err.message.contains("statement #11"), "{err}");
    assert!(!session.in_transaction());
    drop(session);
    let mut session = Session::open(tmp.join("data")).unwrap();
    assert_eq!(
        rows(&mut session, "SELECT COUNT(*), MAX(id) FROM t"),
        [format!(
            "{:?}",
            [rustsql::Value::BigInt(2510), rustsql::Value::Int(3009)]
        )]
    );

    // A file that manages its own transactions keeps them.
    let own = "SET autocommit = 0;\n".to_owned() + &inserts(4000..4005) + "ROLLBACK;\n";
    import_logical_sql(&mut session, &own).unwrap();
    assert_eq!(
        rows(&mut session, "SELECT * FROM t WHERE id >= 4000").len(),
        0
    );
}

#[test]
fn import_batch_larger_than_a_transaction_is_split() {
    let tmp = TempDir::new("batch_big");
    // A transaction of at most 64 pages: a few dozen of these rows.
    let config = PersistentStoreConfig {
        max_tx_dirty_pages: 64,
        ..PersistentStoreConfig::default()
    };
    let catalog = Catalog::open_with_config(tmp.join("data"), config).unwrap();
    let mut session = Session::with_owned_catalog(SessionConfig::default(), catalog);
    run(
        &mut session,
        "CREATE TABLE t (id INT PRIMARY KEY, v LONGTEXT)",
    );
    let value = "x".repeat(20_000);
    let script: String = (0..200)
        .map(|id| format!("INSERT INTO t VALUES ({id}, '{value}');\n"))
        .collect();
    let report = import_logical_sql(&mut session, &script).unwrap();
    assert_eq!(report.rows_inserted, 200);
    assert_eq!(rows(&mut session, "SELECT id FROM t").len(), 200);
    // A statement that no transaction holds still fails as it did, and keeps what was before.
    let huge: Vec<String> = (501..512)
        .map(|id| format!("({id}, '{}')", "y".repeat(60_000)))
        .collect();
    let script = format!(
        "INSERT INTO t VALUES (500, 'a');\nINSERT INTO t VALUES {};\n",
        huge.join(",")
    );
    let err = import_logical_sql(&mut session, &script).unwrap_err();
    assert_eq!(err.errno, 1197, "{err}");
    assert_eq!(rows(&mut session, "SELECT id FROM t").len(), 201);
    drop(session);
    assert!(rustsql::integrity_check(tmp.join("data")).is_ok());
}

// ============================================================================
// 5. A data directory that lost its database file is not started empty
// ============================================================================

/// Runs `serve` on `data` and returns its exit and messages, or `None` if it started.
fn serve_refusal(data: &Path) -> Option<String> {
    let mut child = Command::new(BIN)
        .args([
            "serve",
            "--port",
            "0",
            "--user",
            "root",
            "--database",
            "app",
        ])
        .arg("--data-dir")
        .arg(data)
        .env("RUSTSQL_PASSWORD", PW)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut ready = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut ready)
        .unwrap();
    let started = !ready.is_empty();
    if started {
        child.kill().unwrap();
    }
    let out = child.wait_with_output().unwrap();
    (!started).then(|| String::from_utf8_lossy(&out.stderr).into_owned())
}

#[test]
fn serve_refuses_a_data_directory_without_its_database() {
    let tmp = TempDir::new("lost_db");
    let new = tmp.join("new");
    assert_eq!(serve_refusal(&new), None, "a new directory starts");
    // A directory with only the lock file, or with files of the user's own, is new too.
    fs::write(tmp.join("new/notes.txt"), "mine").unwrap();
    assert_eq!(serve_refusal(&new), None);

    let data = tmp.join("data");
    let server = Server::start(&data);
    let mut client = server.connect();
    client
        .query_bytes(b"CREATE TABLE app.t (id INT PRIMARY KEY)")
        .unwrap();
    // The checkpoint moves the table to the database file: the WAL alone cannot rebuild it.
    shut_down(server);
    let server = Server::start(&data);
    let mut client = server.connect();
    client.query_bytes(b"INSERT INTO app.t VALUES (1)").unwrap();
    drop(server); // killed, so the WAL holds this commit

    for emptied in [false, true] {
        for left in ["rustsql.wal", "rustsql.auth"] {
            let dir = tmp.join(&format!("lost_{emptied}_{left}"));
            fs::create_dir_all(&dir).unwrap();
            fs::copy(data.join(left), dir.join(left)).unwrap();
            if emptied {
                fs::write(dir.join("rustsql.db"), b"").unwrap();
            }
            let message = serve_refusal(&dir)
                .unwrap_or_else(|| panic!("started an empty database over {left}"));
            assert!(message.contains("rustsql.db"), "{message}");
            assert!(message.contains(left), "{message}");
            // Nothing was written: the files are as they were.
            assert_eq!(
                fs::read(dir.join(left)).unwrap(),
                fs::read(data.join(left)).unwrap()
            );
            assert_eq!(dir.join("rustsql.db").exists(), emptied);
            assert!(Session::open(&dir).is_err(), "library open refuses too");
        }
    }
    assert_eq!(
        serve_refusal(&data),
        None,
        "the real directory still starts"
    );
}

// ============================================================================
// 6. A damaged page is reported when it is read, never returned as data
// ============================================================================

/// Flips one byte of the database file inside the first copy of `needle`.
fn flip_byte_in(db: &Path, needle: &[u8]) {
    let mut bytes = fs::read(db).unwrap();
    let at = bytes
        .windows(needle.len())
        .position(|w| w == needle)
        .expect("needle is stored in the database file");
    bytes[at + needle.len() / 2] ^= 0x01;
    fs::write(db, bytes).unwrap();
}

#[test]
fn flipped_byte_is_detected_when_its_page_is_read() {
    let tmp = TempDir::new("checksum");
    let data = tmp.join("data");
    // One value inside a B-tree page and one long enough for overflow pages.
    let long = format!("{}OVERFLOW-NEEDLE{}", "a".repeat(2_500), "b".repeat(500));
    {
        let mut s = Session::open(&data).unwrap();
        run(&mut s, "CREATE DATABASE app");
        run(&mut s, "USE app");
        run(
            &mut s,
            "CREATE TABLE small (id INT PRIMARY KEY, v VARCHAR(40))",
        );
        run(&mut s, "CREATE TABLE big (id INT PRIMARY KEY, v LONGTEXT)");
        run(&mut s, "CREATE TABLE other (id INT PRIMARY KEY)");
        for chunk in (1..=600).collect::<Vec<u32>>().chunks(60) {
            let values: Vec<String> = chunk
                .iter()
                .map(|&id| match id {
                    500 => "(500, 'ROW-NEEDLE')".to_owned(),
                    _ => format!("({id}, 'row number {id:020}')"),
                })
                .collect();
            run(
                &mut s,
                &format!("INSERT INTO small VALUES {}", values.join(",")),
            );
        }
        run(&mut s, "INSERT INTO other VALUES (1)");
        run(&mut s, &format!("INSERT INTO big VALUES (1, '{long}')"));
        s.flush().unwrap();
    }
    let db = data.join("rustsql.db");
    for (needle, table) in [(&b"ROW-NEEDLE"[..], "small"), (b"OVERFLOW-NEEDLE", "big")] {
        let saved = fs::read(&db).unwrap();
        flip_byte_in(&db, needle);
        // Startup reads page 0 and the catalog only, so it succeeds.
        let mut s = Session::open(&data).unwrap();
        run(&mut s, "USE app");
        for sql in [
            format!("SELECT v FROM {table}"),
            format!(
                "SELECT v FROM {table} WHERE id = {}",
                if table == "small" { 500 } else { 1 }
            ),
        ] {
            let err = s.execute_one(&sql).expect_err(&sql);
            assert_eq!(err.errno, 1030, "{err}");
            assert!(err.message.to_lowercase().contains("checksum"), "{err}");
        }
        assert_eq!(rows(&mut s, "SELECT * FROM other").len(), 1);
        drop(s);
        // Through the server the result ends in the error, after rows from sound pages at most.
        let server = Server::start(&data);
        let err = server
            .connect()
            .select(&format!("SELECT v FROM app.{table}"))
            .expect_err("a damaged page over the wire");
        assert_eq!(err.0, 1030, "{}", err.1);
        drop(server);
        let check = rustsql::integrity_check(&data);
        assert!(check.is_err(), "check reads every page: {check:?}");
        fs::write(&db, saved).unwrap();
    }
    assert!(rustsql::integrity_check(&data).is_ok());
}

// ============================================================================
// 7. SHUTDOWN and the stop file end the server cleanly
// ============================================================================

/// The exit status of a server that was asked to stop.
fn wait_exit(server: &mut Server) -> std::process::ExitStatus {
    let started = Instant::now();
    loop {
        if let Some(status) = server.child.try_wait().unwrap() {
            return status;
        }
        assert!(
            started.elapsed() < Duration::from_secs(30),
            "the server did not stop"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// A checkpointed server leaves a write-ahead log of one header.
fn assert_checkpointed(data: &Path) {
    assert_eq!(fs::metadata(data.join("rustsql.wal")).unwrap().len(), 32);
}

#[test]
fn shutdown_statement_ends_the_server_cleanly() {
    let tmp = TempDir::new("shutdown");
    let data = tmp.join("data");
    let mut server = Server::start(&data);
    let mut admin = server.connect();
    for sql in [
        "CREATE TABLE app.t (id INT PRIMARY KEY, v INT)",
        "INSERT INTO app.t VALUES (1, 0)",
        "CREATE USER 'u'@'127.0.0.1' IDENTIFIED BY 'pw'",
        "GRANT SELECT ON app.* TO 'u'@'127.0.0.1'",
    ] {
        admin.query_bytes(sql.as_bytes()).unwrap();
    }
    let mut user = Client::connect_as(server.port, "u");
    let err = user.query_bytes(b"SHUTDOWN").unwrap_err();
    assert_eq!(err.0, 1227, "{}", err.1);
    assert!(err.1.contains("SHUTDOWN privilege"), "{}", err.1);
    let err = admin
        .query_bytes(b"GRANT SHUTDOWN ON app.* TO 'u'@'127.0.0.1'")
        .unwrap_err();
    assert_eq!(err.0, 1221, "{}", err.1);

    // An open transaction holds a row lock, another statement waits for it.
    let mut holder = server.connect();
    holder.query_bytes(b"BEGIN").unwrap();
    holder
        .query_bytes(b"UPDATE app.t SET v = 1 WHERE id = 1")
        .unwrap();
    holder
        .query_bytes(b"INSERT INTO app.t VALUES (2, 2)")
        .unwrap();
    let mut waiter = server.connect();
    // Only an interruption may end its wait.
    waiter
        .query_bytes(b"SET SESSION innodb_lock_wait_timeout = 600")
        .unwrap();
    let waiting = std::thread::spawn(move || {
        waiter
            .query_bytes(b"UPDATE app.t SET v = 3 WHERE id = 1")
            .unwrap_err()
    });
    let started = Instant::now();
    while admin
        .select("SELECT * FROM performance_schema.data_lock_waits")
        .unwrap()
        == 0
    {
        assert!(started.elapsed() < Duration::from_secs(60), "no lock wait");
        std::thread::sleep(Duration::from_millis(2));
    }
    admin
        .query_bytes(b"INSERT INTO app.t VALUES (3, 3)")
        .unwrap();

    admin
        .query_bytes(b"GRANT SHUTDOWN ON *.* TO 'u'@'127.0.0.1'")
        .unwrap();
    user.query_bytes(b"SHUTDOWN").unwrap();
    assert!(wait_exit(&mut server).success());
    let ended = waiting.join().unwrap();
    assert_eq!(
        ended.0, 1317,
        "the waiting statement is interrupted: {}",
        ended.1
    );
    assert!(holder.query_bytes(b"COMMIT").is_err());
    assert_checkpointed(&data);

    let mut session = Session::open(&data).unwrap();
    assert_eq!(
        rows(&mut session, "SELECT id, v FROM app.t ORDER BY id"),
        [(1, 0), (3, 3)]
            .map(|(id, v)| format!("{:?}", [rustsql::Value::Int(id), rustsql::Value::Int(v)]))
    );
    let err = session.execute_one("SHUTDOWN").unwrap_err();
    assert!(err.message.contains("server"), "{err}");
}

#[test]
fn stop_file_ends_the_server_cleanly() {
    let tmp = TempDir::new("stopfile");
    let data = tmp.join("data");
    fs::create_dir_all(&data).unwrap();
    // Left from before the server started: it is no request to stop.
    fs::write(data.join("rustsql.stop"), "").unwrap();
    let mut server = Server::start(&data);
    std::thread::sleep(Duration::from_millis(500));
    assert!(server.child.try_wait().unwrap().is_none());
    server
        .connect()
        .query_bytes(b"CREATE TABLE app.t (id INT PRIMARY KEY)")
        .unwrap();
    fs::write(data.join("rustsql.stop"), "").unwrap();
    assert!(wait_exit(&mut server).success());
    assert!(!data.join("rustsql.stop").exists());
    assert_checkpointed(&data);
}

// ============================================================================
// 8. The server logs what an operator needs, and no statements or passwords
// ============================================================================

/// Stops the server and returns what it wrote to standard error.
fn stop_and_read_log(mut server: Server) -> String {
    let mut stderr = server.child.stderr.take().unwrap();
    let data_log = std::thread::spawn(move || {
        let mut text = String::new();
        stderr.read_to_string(&mut text).unwrap();
        text
    });
    let _ = server.connect().command(COM_QUERY, b"SHUTDOWN");
    wait_exit(&mut server);
    data_log.join().unwrap()
}

fn logged<'a>(log: &'a str, level: &str, text: &str) -> Vec<&'a str> {
    log.lines()
        .filter(|line| line.contains(&format!("Z [{level}] ")) && line.contains(text))
        .collect()
}

#[test]
fn server_logs_events_and_no_statements_or_passwords() {
    let tmp = TempDir::new("log");
    let data = tmp.join("data");
    let server = Server::start_with(&data, |c| {
        c.stderr(Stdio::piped());
    });
    server
        .connect()
        .query_bytes(b"CREATE TABLE app.t (v VARCHAR(40))")
        .unwrap();
    server
        .connect()
        .query_bytes(b"INSERT INTO app.t VALUES ('VALUE-IN-A-QUERY')")
        .unwrap();
    for _ in 0..30 {
        Client::try_connect(server.port, "intruder\nfake line", "WRONG-PASSWORD")
            .expect_err("wrong password");
    }
    let port = server.port;
    let log = stop_and_read_log(server);

    assert_eq!(logged(&log, "INFO", "starting").len(), 1, "{log}");
    assert_eq!(logged(&log, "INFO", "recovery").len(), 1, "{log}");
    let listening = format!("listening on 127.0.0.1:{port}");
    assert_eq!(logged(&log, "INFO", &listening).len(), 1, "{log}");
    let failures = logged(&log, "WARN", "login failed");
    assert!((1..=10).contains(&failures.len()), "{log}");
    assert!(failures[0].contains("intruder"), "{log}");
    assert_eq!(
        logged(&log, "INFO", "shutting down: SHUTDOWN").len(),
        1,
        "{log}"
    );
    assert_eq!(logged(&log, "INFO", "shutdown complete").len(), 1, "{log}");
    for secret in [
        "WRONG-PASSWORD",
        "VALUE-IN-A-QUERY",
        "INSERT INTO",
        "\nfake line",
    ] {
        assert!(!log.contains(secret), "{secret:?} in {log}");
    }
    assert!(log.lines().all(|line| line.starts_with("20")), "{log}");

    let quiet = Server::start_with(&data, |c| {
        c.args(["--log-level", "error"]).stderr(Stdio::piped());
    });
    let log = stop_and_read_log(quiet);
    assert_eq!(log, "", "nothing to report at the error level");
}

#[test]
fn a_missing_file_of_accounts_is_logged() {
    let tmp = TempDir::new("no_accounts");
    let data = tmp.join("data");
    let start = || {
        Server::start_with(&data, |c| {
            c.stderr(Stdio::piped());
        })
    };
    let warnings = |log: &str| logged(log, "WARN", "no rustsql.auth").len();
    let server = start();
    (server.connect().query_bytes(b"CREATE TABLE app.t (v INT)")).unwrap();
    let log = stop_and_read_log(server);
    assert_eq!(warnings(&log), 0, "{log}");
    let log = stop_and_read_log(start());
    assert_eq!(warnings(&log), 0, "{log}");
    // The database has a mark that there were accounts, so it does not start without them.
    fs::remove_file(data.join("rustsql.auth")).unwrap();
    let refused = Command::new(BIN)
        .args(["serve", "--port", "0", "--user", "root"])
        .args(["--database", "app", "--data-dir"])
        .arg(&data)
        .env("RUSTSQL_PASSWORD", PW)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut refused = Server {
        child: refused,
        port: 0,
    };
    wait_exit(&mut refused);
    let mut log = String::new();
    let mut stderr = refused.child.stderr.take().unwrap();
    stderr.read_to_string(&mut log).unwrap();
    assert!(log.contains("rustsql.auth is missing"), "{log}");

    let server = Server::start_with(&data, |c| {
        c.arg("--new-accounts").stderr(Stdio::piped());
    });
    let log = stop_and_read_log(server);
    assert_eq!(warnings(&log), 1, "{log}");
}

#[test]
fn server_logs_storage_failures() {
    let tmp = TempDir::new("log_storage");
    let (data, archive) = (tmp.join("data"), tmp.join("archive"));
    let server = Server::start_with(&data, |c| {
        c.arg("--wal-archive-dir")
            .arg(&archive)
            .stderr(Stdio::piped());
    });
    server
        .connect()
        .query_bytes(b"CREATE TABLE app.t (id INT PRIMARY KEY)")
        .unwrap();
    // The archive disappears: the next checkpoint cannot keep the WAL safe.
    fs::remove_dir_all(&archive).unwrap();
    fs::write(&archive, "not a directory").unwrap();
    let mut server = server;
    let mut stderr = server.child.stderr.take().unwrap();
    server.connect().query_bytes(b"SHUTDOWN").unwrap();
    assert!(!wait_exit(&mut server).success(), "the checkpoint failed");
    let mut log = String::new();
    stderr.read_to_string(&mut log).unwrap();
    assert!(
        !logged(&log, "ERROR", "checkpoint failed").is_empty(),
        "{log}"
    );
    assert_eq!(
        logged(&log, "ERROR", "writes are stopped").len(),
        1,
        "{log}"
    );
}

// ============================================================================
// 9. A WAL archive is verified only if it is this database's and reaches it
// ============================================================================

fn archiving_session(data: &Path, archive: &Path) -> Session {
    let config = PersistentStoreConfig {
        wal_archive_dir: Some(archive.to_owned()),
        ..PersistentStoreConfig::default()
    };
    let catalog = Catalog::open_with_config(data, config).unwrap();
    Session::with_owned_catalog(SessionConfig::default(), catalog)
}

/// One archiving session that commits `sql` and checkpoints.
fn archive_one(data: &Path, archive: &Path, sql: &str) {
    let mut s = archiving_session(data, archive);
    run(&mut s, sql);
    s.flush().unwrap();
}

fn archive_verify(archive: &Path, extra: &[(&str, &Path)]) -> (bool, String) {
    let mut command = Command::new(BIN);
    command
        .arg("archive-verify")
        .arg("--wal-archive")
        .arg(archive);
    for (flag, path) in extra {
        command.arg(flag).arg(path);
    }
    let out = command.output().unwrap();
    let text =
        String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
    (out.status.success(), text)
}

#[test]
fn an_empty_wrong_or_short_wal_archive_is_not_verified() {
    let tmp = TempDir::new("archive");
    let (data, archive) = (tmp.join("data"), tmp.join("archive"));
    let (other, other_archive) = (tmp.join("other"), tmp.join("other_archive"));
    let empty = tmp.join("empty");
    fs::create_dir_all(&empty).unwrap();
    for (data, archive) in [(&data, &archive), (&other, &other_archive)] {
        archive_one(data, archive, "CREATE TABLE t (id INT PRIMARY KEY)");
    }
    // The archive as it was before the backup: a stale copy.
    let stale = tmp.join("stale");
    fs::create_dir_all(&stale).unwrap();
    for entry in fs::read_dir(&archive).unwrap() {
        let entry = entry.unwrap();
        fs::copy(entry.path(), stale.join(entry.file_name())).unwrap();
    }
    archive_one(&data, &archive, "INSERT INTO t VALUES (1)");
    archive_one(&data, &archive, "INSERT INTO t VALUES (2)");
    let backup = tmp.join("backup");
    backup_data_dir_with_wal_archive(&data, &backup, Some(&archive)).unwrap();

    let report = verify_wal_archive_dir(&empty).unwrap();
    assert!(!report.verified, "{report:?}");
    let (ok, text) = archive_verify(&empty, &[]);
    assert!(!ok && text.contains("no WAL segments"), "{text}");

    for database in [
        ("--data-dir", data.as_path()),
        ("--backup-dir", backup.as_path()),
    ] {
        let (ok, text) = archive_verify(&archive, &[database]);
        assert!(
            ok && text.contains("verified: true"),
            "{database:?}: {text}"
        );
        let (ok, text) = archive_verify(&other_archive, &[database]);
        assert!(!ok && text.contains("timeline"), "{database:?}: {text}");
        let (ok, text) = archive_verify(&stale, &[database]);
        assert!(!ok && text.contains("missing"), "{database:?}: {text}");
    }

    for (wrong, expected) in [
        (&empty, "no WAL segments"),
        (&stale, "missing"),
        (&other_archive, "timeline"),
    ] {
        let target = tmp.join("target_wrong");
        let err = restore_backup_pitr(&backup, wrong, &target, &PitrRestoreOptions::latest())
            .expect_err("restore from a wrong archive");
        assert!(err.message.contains(expected), "{err}");
        assert!(!target.join("rustsql.db").exists());
    }
    let target = tmp.join("target");
    let report =
        restore_backup_pitr(&backup, &archive, &target, &PitrRestoreOptions::latest()).unwrap();
    assert_eq!(report.total_rows, 2);
}

#[test]
fn a_bound_archive_without_segments_is_told_from_an_empty_directory() {
    let tmp = TempDir::new("archive_new");
    let (data, archive) = (tmp.join("data"), tmp.join("archive"));
    let server = Server::start_with(&data, |c| {
        c.arg("--wal-archive-dir").arg(&archive);
    });
    server
        .connect()
        .query_bytes(b"CREATE TABLE app.t (id INT PRIMARY KEY)")
        .unwrap();
    drop(server); // killed before any checkpoint
    let server = Server::start(&data);
    drop(server);
    let (ok, text) = archive_verify(&archive, &[]);
    assert!(ok && text.contains("segments: 0"), "{text}");
    let (ok, text) = archive_verify(&archive, &[("--data-dir", &data)]);
    assert!(ok, "{text}");
    let other = tmp.join("other");
    archive_one(
        &other,
        &tmp.join("other_archive"),
        "CREATE TABLE t (id INT)",
    );
    let (ok, text) = archive_verify(&archive, &[("--data-dir", &other)]);
    assert!(!ok && text.contains("timeline"), "{text}");

    // A database with a history, whose first archiving backup had nothing left to archive.
    let (old, old_archive, backup) = (tmp.join("old"), tmp.join("old_archive"), tmp.join("bkp"));
    for sql in [
        "CREATE TABLE t (id INT PRIMARY KEY)",
        "INSERT INTO t VALUES (1)",
    ] {
        let mut s = Session::open(&old).unwrap();
        run(&mut s, sql);
        s.flush().unwrap();
    }
    backup_data_dir_with_wal_archive(&old, &backup, Some(&old_archive)).unwrap();
    for database in [("--backup-dir", &backup), ("--data-dir", &old)] {
        let (ok, text) = archive_verify(&old_archive, &[(database.0, database.1)]);
        assert!(ok && text.contains("segments: 0"), "{text}");
    }
    restore_backup_pitr(
        &backup,
        &old_archive,
        tmp.join("restored"),
        &PitrRestoreOptions::latest(),
    )
    .unwrap();
}

// ============================================================================
// 10. Spill directories of dead processes are removed at startup
// ============================================================================

#[test]
fn startup_removes_spill_directories_of_dead_processes_only() {
    let tmp = TempDir::new("spill");
    let spill = tmp.join("temp");
    let dir = |name: &str| {
        let dir = spill.join(name);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("sort_1.run"), b"rows").unwrap();
        dir
    };
    // Its process died: nothing holds the lock.
    let dead = dir("rustsql_spill_999999_1_aa");
    fs::write(dead.join("owner.lock"), b"").unwrap();
    // Its process lives and holds the lock.
    let live = dir("rustsql_spill_999998_1_bb");
    let owner = fs::File::create(live.join("owner.lock")).unwrap();
    owner.lock().unwrap();
    // Not known to be abandoned, or not ours.
    let unknown = dir("rustsql_spill_999997_1_cc");
    let foreign = dir("something_else");
    fs::write(foreign.join("owner.lock"), b"").unwrap();

    let _server = Server::start_in_temp(&tmp.join("data"), &spill);
    assert!(!dead.exists(), "the abandoned directory is removed");
    for kept in [&live, &unknown, &foreign] {
        assert!(kept.join("sort_1.run").exists(), "{}", kept.display());
    }
}

// ============================================================================
// 11. AUTO_INCREMENT values are not handed out again after a restart
// ============================================================================

/// Inserts one row and returns its `AUTO_INCREMENT` value (below 251).
fn insert_id(client: &mut Client, table: &str) -> u8 {
    let sql = format!("INSERT INTO app.{table} (v) VALUES (0)");
    client.command(COM_QUERY, sql.as_bytes()).unwrap()[2]
}

fn shut_down(mut server: Server) {
    server.connect().query_bytes(b"SHUTDOWN").unwrap();
    wait_exit(&mut server);
}

#[test]
fn auto_increment_values_of_lost_rows_stay_used_after_a_restart() {
    let tmp = TempDir::new("auto_inc");
    let data = tmp.join("data");
    let server = Server::start(&data);
    let mut client = server.connect();
    for table in ["rolled_back", "open", "emptied"] {
        let sql = format!("CREATE TABLE app.{table} (id INT AUTO_INCREMENT PRIMARY KEY, v INT)");
        client.query_bytes(sql.as_bytes()).unwrap();
        assert_eq!(insert_id(&mut client, table), 1);
    }
    client.query_bytes(b"BEGIN").unwrap();
    assert_eq!(insert_id(&mut client, "rolled_back"), 2);
    assert_eq!(insert_id(&mut client, "rolled_back"), 3);
    client.query_bytes(b"ROLLBACK").unwrap();
    assert_eq!(insert_id(&mut client, "emptied"), 2);
    client.query_bytes(b"TRUNCATE TABLE app.emptied").unwrap();
    drop(client);
    shut_down(server);

    let server = Server::start(&data);
    let mut client = server.connect();
    assert_eq!(insert_id(&mut client, "rolled_back"), 4);
    assert_eq!(
        insert_id(&mut client, "emptied"),
        1,
        "TRUNCATE starts again"
    );
    // Held by a transaction that is open when the server is killed.
    client.query_bytes(b"BEGIN").unwrap();
    assert_eq!(insert_id(&mut client, "open"), 2);
    assert_eq!(insert_id(&mut client, "open"), 3);
    std::thread::sleep(Duration::from_millis(2500));
    drop(server); // killed

    let server = Server::start(&data);
    assert_eq!(insert_id(&mut server.connect(), "open"), 4);
}
