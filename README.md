# Redis Server from Scratch (C++)

A Redis-compatible in-memory database built from scratch in **Modern C++17**, implementing networking, concurrent request handling, persistence, replication, authentication, transactions, and multiple Redis data structures without using the Redis source code or libraries.

The project focuses on understanding how modern in-memory databases are built internally, covering protocol design, distributed systems, synchronization, persistence, and storage engines.

---

## Features

### Networking & Protocol

- TCP server using POSIX sockets
- Concurrent client handling using multithreading
- Compatible with `redis-cli`
- Complete RESP (Redis Serialization Protocol) parser and encoder

---

### Supported Data Structures

#### Strings

- SET
- GET
- INCR
- TYPE
- KEYS
- PX Expiration

#### Lists

- LPUSH
- RPUSH
- LPOP
- LRANGE
- LLEN
- BLPOP (blocking queue)

#### Streams

- XADD
- XRANGE
- XREAD
- Blocking stream reads
- Auto-generated Stream IDs

#### Sorted Sets

- ZADD
- ZRANGE
- ZRANK
- ZCARD
- ZREM
- ZSCORE

#### Geospatial Index

- GEOADD
- GEOPOS
- GEOSEARCH

Implemented using custom **52-bit Geohash encoding**, binary space partitioning, and the Haversine distance formula.

---

## Advanced Features

### Transactions

Implemented Redis transaction support including

- MULTI
- EXEC
- DISCARD
- WATCH
- UNWATCH

Uses optimistic locking with version tracking to detect concurrent key modifications.

---

### Authentication & ACL

Implemented Redis ACL commands

- AUTH
- ACL WHOAMI
- ACL GETUSER
- ACL SETUSER

Features

- SHA-256 password hashing
- Connection-level authentication
- Dynamic user management
- Password storage using hashes only

---

### Persistence

#### RDB

- Binary snapshot loading
- TTL decoding
- Length-prefixed string decoding

#### Append Only File (AOF)

- Command logging
- Crash recovery
- Startup replay

---

### Master–Replica Replication

Implemented Redis replication protocol including

- PSYNC
- REPLCONF
- WAIT

Features

- Full synchronization
- Continuous command propagation
- Replica offset tracking
- Asynchronous acknowledgements

---

## Architecture

```
                 +----------------------+
                 |      redis-cli       |
                 +----------+-----------+
                            |
                     RESP Protocol
                            |
                   TCP Socket Server
                            |
               +------------+------------+
               |                         |
         Client Thread             Client Thread
               |                         |
          RESP Parser              RESP Parser
               |                         |
               +------------+------------+
                            |
                   Command Dispatcher
                            |
      +----------+----------+----------+-----------+
      |          |          |          |           |
   Strings     Lists     Streams   Sorted Sets   GEO
      |          |          |          |           |
      +----------+----------+----------+-----------+
                            |
                Transactions / Authentication
                            |
             Persistence (RDB + Append Only File)
                            |
                 Master-Replica Replication
```

---

## Technologies Used

- Modern C++17
- POSIX Sockets
- Multithreading
- Mutexes
- Condition Variables
- STL Containers
- SHA-256
- Geohashing
- CMake / Make

---

## Build

```bash
make
```

or

```bash
g++ server.cpp -std=c++17 -pthread -O2 -o redis-server
```

---

## Run

```bash
./redis-server
```

Run on another port

```bash
./redis-server --port 6380
```

Enable AOF

```bash
./redis-server \
    --appendonly yes \
    --dir ./data
```

Start a replica

```bash
./redis-server \
    --port 6380 \
    --replicaof "127.0.0.1 6379"
```

---

# Example Usage

### Strings

```bash
redis-cli SET name Robi
OK

redis-cli GET name
"Robi"

redis-cli INCR counter
(integer) 1
```

---

### Lists

```bash
redis-cli LPUSH nums 1 2 3

redis-cli LRANGE nums 0 -1

1) "3"
2) "2"
3) "1"
```

---

### Sorted Sets

```bash
redis-cli ZADD leaderboard 100 Alice
(integer) 1

redis-cli ZADD leaderboard 250 Bob
(integer) 1

redis-cli ZRANGE leaderboard 0 -1

1) "Alice"
2) "Bob"
```

---

### Streams

```bash
redis-cli XADD events * user Alice

"1749834875-0"

redis-cli XRANGE events - +

1) 1) "1749834875-0"
   2) 1) "user"
      2) "Alice"
```

---

### Geospatial

```bash
redis-cli GEOADD cities 77.2090 28.6139 Delhi
(integer) 1

redis-cli GEOPOS cities Delhi

1) 1) "77.20900386571884"
   2) "28.613900448843834"

redis-cli GEOSEARCH cities \
FROMLONLAT 77.20 28.61 \
BYRADIUS 50 km

1) "Delhi"
```

---

### Transactions

```bash
redis-cli MULTI

OK

redis-cli SET x 10

QUEUED

redis-cli SET y 20

QUEUED

redis-cli EXEC

1) OK
2) OK
```

---

### Authentication

```bash
redis-cli ACL SETUSER default >mypassword

OK

redis-cli AUTH default mypassword

OK

redis-cli ACL WHOAMI

"default"
```

---

### Replication

Terminal 1

```bash
./redis-server
```

Terminal 2

```bash
./redis-server \
--port 6380 \
--replicaof "127.0.0.1 6379"
```

Terminal 3

```bash
redis-cli -p 6379 SET language C++
```

Terminal 4

```bash
redis-cli -p 6380 GET language

"C++"
```

---

## Highlights

- Built an in-memory Redis-compatible database from scratch
- Implemented RESP without external libraries
- Supports concurrent clients using multithreading
- Includes transactions with optimistic concurrency control
- Implements Redis replication protocol
- Supports authentication with hashed passwords
- Includes RDB and AOF persistence
- Implements geospatial indexing using custom Geohash encoding

---

## Future Improvements

- Redis Cluster
- Pub/Sub
- Lua scripting
- RESP3
- LRU/LFU eviction
- Snapshot creation (SAVE/BGSAVE)
- Memory optimization