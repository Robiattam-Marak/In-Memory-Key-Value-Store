#include <iostream>
#include <string>
#include <vector>
#include <deque>
#include <map>
#include <thread>
#include <unordered_map>
#include <mutex>
#include <chrono>
#include <sstream>
#include <sys/socket.h>
#include <netinet/in.h>
#include <unistd.h>
#include <cstring>
#include <algorithm>
#include <condition_variable>
#include <cstdint>
#include <arpa/inet.h>
#include <fstream>
#include <sys/stat.h>
#include <sys/types.h>
#include <set>
#include <cmath>
#include <iomanip>

// --- Custom Types ---

struct StreamID {
    uint64_t ms;
    uint64_t seq;
    
    bool operator<(const StreamID& other) const {
        if (ms != other.ms) return ms < other.ms;
        return seq < other.seq;
    }
    
    bool operator<=(const StreamID& other) const {
        return (*this < other) || (ms == other.ms && seq == other.seq);
    }
    
    std::string to_string() const {
        return std::to_string(ms) + "-" + std::to_string(seq);
    }
};

struct ParsedStreamID {
    StreamID id;
    bool is_valid;
    std::string error_msg;
};

struct SortedSet {
    std::unordered_map<std::string, double> members;
    std::set<std::pair<double, std::string>> ordered;
};

struct User {
    std::vector<std::string> flags;
    std::vector<std::string> passwords; // Stores SHA256 hashes
};

// --- Global State ---

std::unordered_map<std::string, std::string> kv_store;
std::unordered_map<std::string, std::deque<std::string>> list_store;
std::unordered_map<std::string, std::map<StreamID, std::vector<std::string>>> stream_store;
std::unordered_map<std::string, SortedSet> zset_store;
std::unordered_map<std::string, std::chrono::time_point<std::chrono::system_clock>> expiry_store;
std::unordered_map<std::string, uint64_t> key_versions;
std::mutex store_mutex;

// Authentication Store
std::unordered_map<std::string, User> users_store = {
    {"default", {{"nopass"}, {}}}
};
std::mutex users_mutex;

std::condition_variable list_cv;
std::condition_variable stream_cv;

// --- RDB Persistence Configuration ---
std::string rdb_dir = "";
std::string rdb_filename = "";

// --- AOF Persistence Configuration ---
std::string aof_appendonly = "no";
std::string aof_appenddirname = "appendonlydir";
std::string aof_appendfilename = "appendonly.aof";
std::string aof_appendfsync = "everysec";
std::ofstream aof_file;

// --- Replication State ---
std::string server_role = "master";
std::string master_replid = "8371b4fb1155b71f4a04d3e1bc3e18c4a990aeeb";
uint64_t master_repl_offset = 0;

std::mutex replicas_mutex;
std::unordered_map<int, uint64_t> replicas; 
std::condition_variable wait_cv;

// --- Geospatial Configuration ---
const double GEO_LAT_MIN = -85.05112878;
const double GEO_LAT_MAX = 85.05112878;
const double GEO_LONG_MIN = -180.0;
const double GEO_LONG_MAX = 180.0;
const double EARTH_RADIUS_M = 6372797.560856;
const double M_PI_VAL = 3.14159265358979323846;

// --- Helper Functions ---

// Minimal SHA-256 Implementation directly embedded to avoid linking dependencies
std::string compute_sha256(const std::string& data) {
    uint32_t k[64] = {
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
    };

    uint32_t h[8] = {
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
    };

    std::vector<uint8_t> bytes(data.begin(), data.end());
    uint64_t bit_len = bytes.size() * 8;
    bytes.push_back(0x80);
    while ((bytes.size() % 64) != 56) bytes.push_back(0x00);
    for (int i = 7; i >= 0; --i) bytes.push_back((bit_len >> (i * 8)) & 0xFF);

    for (size_t offset = 0; offset < bytes.size(); offset += 64) {
        uint32_t w[64];
        for (int i = 0; i < 16; ++i) {
            w[i] = (bytes[offset + i * 4] << 24) | (bytes[offset + i * 4 + 1] << 16) |
                   (bytes[offset + i * 4 + 2] << 8) | (bytes[offset + i * 4 + 3]);
        }
        for (int i = 16; i < 64; ++i) {
            uint32_t s0 = (w[i - 15] >> 7 | w[i - 15] << 25) ^ (w[i - 15] >> 18 | w[i - 15] << 14) ^ (w[i - 15] >> 3);
            uint32_t s1 = (w[i - 2] >> 17 | w[i - 2] << 15) ^ (w[i - 2] >> 19 | w[i - 2] << 13) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }

        uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], _h = h[7];

        for (int i = 0; i < 64; ++i) {
            uint32_t S1 = (e >> 6 | e << 26) ^ (e >> 11 | e << 21) ^ (e >> 25 | e << 7);
            uint32_t ch = (e & f) ^ (~e & g);
            uint32_t temp1 = _h + S1 + ch + k[i] + w[i];
            uint32_t S0 = (a >> 2 | a << 30) ^ (a >> 13 | a << 19) ^ (a >> 22 | a << 10);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t temp2 = S0 + maj;

            _h = g; g = f; f = e; e = d + temp1;
            d = c; c = b; b = a; a = temp1 + temp2;
        }

        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
        h[4] += e; h[5] += f; h[6] += g; h[7] += _h;
    }

    std::stringstream ss;
    for (int i = 0; i < 8; ++i) {
        ss << std::hex << std::setw(8) << std::setfill('0') << h[i];
    }
    return ss.str();
}

// Geohash Encoding: Binary space partitioning to convert lat/lon into a 52-bit integer score
uint64_t encode_geohash(double lon, double lat) {
    double lat_min = GEO_LAT_MIN, lat_max = GEO_LAT_MAX;
    double lon_min = GEO_LONG_MIN, lon_max = GEO_LONG_MAX;
    uint64_t bits = 0;
    
    for (int step = 0; step < 26; ++step) {
        double lon_mid = (lon_min + lon_max) / 2.0;
        double lat_mid = (lat_min + lat_max) / 2.0;
        
        bits <<= 1;
        if (lat >= lat_mid) {
            bits |= 1;
            lat_min = lat_mid;
        } else {
            lat_max = lat_mid;
        }

        bits <<= 1;
        if (lon >= lon_mid) {
            bits |= 1;
            lon_min = lon_mid;
        } else {
            lon_max = lon_mid;
        }
    }
    return bits;
}

// Geohash Decoding: Reverses the space partitioning to recover floats
void decode_geohash(uint64_t bits, double& lon, double& lat) {
    double lat_min = GEO_LAT_MIN, lat_max = GEO_LAT_MAX;
    double lon_min = GEO_LONG_MIN, lon_max = GEO_LONG_MAX;
    
    for (int step = 0; step < 26; ++step) {
        int lat_bit = (bits >> (52 - 1 - 2 * step)) & 1;
        int lon_bit = (bits >> (52 - 2 - 2 * step)) & 1;
        
        double lat_mid = (lat_min + lat_max) / 2.0;
        if (lat_bit) lat_min = lat_mid;
        else lat_max = lat_mid;
        
        double lon_mid = (lon_min + lon_max) / 2.0;
        if (lon_bit) lon_min = lon_mid;
        else lon_max = lon_mid;
    }
    lon = (lon_min + lon_max) / 2.0;
    lat = (lat_min + lat_max) / 2.0;
}

// GEOPOS formatting rule: high precision floats with stripped trailing zeros
std::string format_geopos_double(double d) {
    char buf[256];
    snprintf(buf, sizeof(buf), "%.15f", d);
    std::string s = buf;
    s.erase(s.find_last_not_of('0') + 1, std::string::npos);
    if (s.back() == '.') s.pop_back();
    return s;
}

// Haversine Distance Calculation (Spherical mapping)
double calculate_distance_m(double lon1, double lat1, double lon2, double lat2) {
    double lat1_rad = lat1 * M_PI_VAL / 180.0;
    double lat2_rad = lat2 * M_PI_VAL / 180.0;
    double dlon = (lon2 - lon1) * M_PI_VAL / 180.0;
    double dlat = (lat2 - lat1) * M_PI_VAL / 180.0;
    
    double a = std::pow(std::sin(dlat / 2.0), 2) + 
               std::cos(lat1_rad) * std::cos(lat2_rad) * std::pow(std::sin(dlon / 2.0), 2);
    double c = 2.0 * std::asin(std::sqrt(a));
    return EARTH_RADIUS_M * c;
}

std::pair<std::vector<std::string>, size_t> parse_single_resp(const std::string& data) {
    std::vector<std::string> args;
    if (data.empty() || data[0] != '*') return {args, 0};

    size_t pos = data.find("\r\n");
    if (pos == std::string::npos) return {args, 0};

    int num_args;
    try { num_args = std::stoi(data.substr(1, pos - 1)); } 
    catch (...) { return {args, 0}; }
    
    pos += 2;

    for (int i = 0; i < num_args; ++i) {
        if (pos >= data.length() || data[pos] != '$') return {args, 0};
        size_t crlf1 = data.find("\r\n", pos);
        if (crlf1 == std::string::npos) return {args, 0};

        int len;
        try { len = std::stoi(data.substr(pos + 1, crlf1 - pos - 1)); } 
        catch (...) { return {args, 0}; }
        
        size_t start = crlf1 + 2;
        if (start + len + 2 > data.length()) return {args, 0};

        args.push_back(data.substr(start, len));
        pos = start + len + 2;
    }
    return {args, pos};
}

std::string encode_resp_array(const std::vector<std::string>& args) {
    std::string res = "*" + std::to_string(args.size()) + "\r\n";
    for (const auto& arg : args) {
        res += "$" + std::to_string(arg.length()) + "\r\n" + arg + "\r\n";
    }
    return res;
}

void propagate(const std::vector<std::string>& args) {
    std::string resp = encode_resp_array(args);
    std::lock_guard<std::mutex> lock(replicas_mutex);
    for (auto& pair : replicas) {
        write(pair.first, resp.c_str(), resp.length());
    }
    master_repl_offset += resp.length();
}

// Forward Declaration for AOF initialization
std::string process_command(const std::vector<std::string>& cmd_args, int client_fd, bool is_replica_recv, bool is_aof_replay, bool& is_authenticated, std::string& auth_user);

// --- File Initialization Engines ---

void load_rdb() {
    if (rdb_dir.empty() || rdb_filename.empty()) return;
    std::string filepath = rdb_dir + "/" + rdb_filename;
    std::ifstream file(filepath, std::ios::binary);
    if (!file.is_open()) return;

    char magic[9];
    file.read(magic, 9); 

    auto read_byte = [&]() -> unsigned char {
        char c; file.read(&c, 1); return static_cast<unsigned char>(c);
    };

    auto read_length_or_int = [&](bool& is_encoded_val, std::string& encoded_str) -> uint64_t {
        unsigned char b = read_byte();
        int type = (b >> 6) & 0x03;
        is_encoded_val = false;
        
        if (type == 3) {
            is_encoded_val = true;
            int format = b & 0x3F;
            if (format == 0) {
                int8_t val; file.read(reinterpret_cast<char*>(&val), 1);
                encoded_str = std::to_string(val);
            } else if (format == 1) {
                int16_t val; file.read(reinterpret_cast<char*>(&val), 2);
                encoded_str = std::to_string(val);
            } else if (format == 2) {
                int32_t val; file.read(reinterpret_cast<char*>(&val), 4);
                encoded_str = std::to_string(val);
            }
            return 0;
        }
        
        uint32_t len = 0;
        if (type == 0) len = b & 0x3F;
        else if (type == 1) {
            unsigned char next = read_byte();
            len = ((b & 0x3F) << 8) | next;
        } else if (type == 2) {
            file.read(reinterpret_cast<char*>(&len), 4);
            len = ntohl(len);
        }
        return len;
    };

    auto read_string = [&]() -> std::string {
        bool is_enc; std::string enc_str;
        uint64_t len = read_length_or_int(is_enc, enc_str);
        if (is_enc) return enc_str;
        std::string s(len, '\0');
        file.read(&s[0], len);
        return s;
    };

    while (file.good() && file.peek() != EOF) {
        unsigned char type = read_byte();
        if (type == 0xFF) break; 
        if (type == 0xFA) { read_string(); read_string(); } 
        else if (type == 0xFE) { bool is_enc; std::string str; read_length_or_int(is_enc, str); } 
        else if (type == 0xFB) { 
            bool is_enc; std::string str; 
            read_length_or_int(is_enc, str); read_length_or_int(is_enc, str); 
        } 
        else if (type == 0xFD) { 
            uint32_t exp; file.read(reinterpret_cast<char*>(&exp), 4);
            uint64_t exp_ms = static_cast<uint64_t>(exp) * 1000;
            unsigned char val_type = read_byte();
            if (val_type == 0) { 
                std::string key = read_string(); std::string val = read_string();
                kv_store[key] = val;
                expiry_store[key] = std::chrono::time_point<std::chrono::system_clock>(std::chrono::milliseconds(exp_ms));
            }
        } 
        else if (type == 0xFC) { 
            uint64_t exp_ms; file.read(reinterpret_cast<char*>(&exp_ms), 8);
            unsigned char val_type = read_byte();
            if (val_type == 0) { 
                std::string key = read_string(); std::string val = read_string();
                kv_store[key] = val;
                expiry_store[key] = std::chrono::time_point<std::chrono::system_clock>(std::chrono::milliseconds(exp_ms));
            }
        } 
        else if (type == 0x00) { 
            std::string key = read_string(); std::string val = read_string();
            kv_store[key] = val;
        }
    }
}

void init_aof() {
    if (aof_appendonly != "yes") return;

    std::string base_dir = rdb_dir.empty() ? "." : rdb_dir;
    std::string aof_dir = base_dir + "/" + aof_appenddirname;

    mkdir(aof_dir.c_str(), 0777);

    std::string manifest_path = aof_dir + "/" + aof_appendfilename + ".manifest";
    std::string active_aof_name = aof_appendfilename + ".1.incr.aof";

    std::ifstream manifest_in(manifest_path);
    if (manifest_in.is_open()) {
        std::string token;
        while (manifest_in >> token) {
            if (token == "file") {
                manifest_in >> active_aof_name;
                break;
            }
        }
        manifest_in.close();
    } else {
        std::ofstream manifest_out(manifest_path);
        manifest_out << "file " << active_aof_name << " seq 1 type i\n";
        manifest_out.close();
    }

    std::string actual_aof_path = aof_dir + "/" + active_aof_name;

    std::ifstream aof_in(actual_aof_path, std::ios::binary);
    if (aof_in.is_open()) {
        std::string buffer((std::istreambuf_iterator<char>(aof_in)), std::istreambuf_iterator<char>());
        aof_in.close();

        bool dummy_auth = true; std::string dummy_user = "default";
        while (!buffer.empty()) {
            auto [args, consumed] = parse_single_resp(buffer);
            if (consumed == 0) break;
            
            process_command(args, -1, false, true, dummy_auth, dummy_user); 
            buffer.erase(0, consumed);
        }
    }

    aof_file.open(actual_aof_path, std::ios::app | std::ios::binary);
}

ParsedStreamID parse_stream_id_for_xadd(const std::string& id_str, const std::map<StreamID, std::vector<std::string>>& stream) {
    ParsedStreamID res; res.is_valid = true;
    uint64_t last_ms = 0; uint64_t last_seq = 0;
    bool is_empty = stream.empty();
    if (!is_empty) { last_ms = stream.rbegin()->first.ms; last_seq = stream.rbegin()->first.seq; }

    if (id_str == "*") {
        auto now = std::chrono::system_clock::now().time_since_epoch();
        res.id.ms = std::chrono::duration_cast<std::chrono::milliseconds>(now).count();
        res.id.seq = (!is_empty && res.id.ms == last_ms) ? last_seq + 1 : ((res.id.ms == 0) ? 1 : 0);
        return res;
    }
    size_t dash_pos = id_str.find('-');
    if (dash_pos != std::string::npos) {
        res.id.ms = std::stoull(id_str.substr(0, dash_pos));
        std::string seq_str = id_str.substr(dash_pos + 1);
        if (seq_str == "*") {
            res.id.seq = (!is_empty && res.id.ms == last_ms) ? last_seq + 1 : ((res.id.ms == 0) ? 1 : 0);
        } else { res.id.seq = std::stoull(seq_str); }
    }
    if (res.id.ms == 0 && res.id.seq == 0) {
        res.is_valid = false; res.error_msg = "-ERR The ID specified in XADD must be greater than 0-0\r\n";
        return res;
    }
    if (!is_empty && (res.id.ms < last_ms || (res.id.ms == last_ms && res.id.seq <= last_seq))) {
        res.is_valid = false; res.error_msg = "-ERR The ID specified in XADD is equal or smaller than the target stream top item\r\n";
        return res;
    }
    return res;
}

StreamID parse_xrange_id(const std::string& id_str, bool is_end) {
    if (id_str == "-") return {0, 0};
    if (id_str == "+") return {UINT64_MAX, UINT64_MAX};
    size_t dash_pos = id_str.find('-');
    if (dash_pos == std::string::npos) { return {std::stoull(id_str), is_end ? UINT64_MAX : 0}; }
    return {std::stoull(id_str.substr(0, dash_pos)), std::stoull(id_str.substr(dash_pos + 1))};
}

// --- Core Command Engine ---

std::string process_command(const std::vector<std::string>& cmd_args, int client_fd, bool is_replica_recv, bool is_aof_replay, bool& is_authenticated, std::string& auth_user) {
    std::string cmd = cmd_args[0];
    std::transform(cmd.begin(), cmd.end(), cmd.begin(), ::toupper);
    std::string response;
    bool is_write_cmd = false;

    // --- Authentication & ACL ---
    if (cmd == "AUTH") {
        if (cmd_args.size() < 3) {
            response = "-ERR wrong number of arguments for 'auth' command\r\n";
        } else {
            std::string username = cmd_args[1];
            std::string password = cmd_args[2];
            std::lock_guard<std::mutex> lock(users_mutex);
            auto it = users_store.find(username);
            if (it == users_store.end()) {
                response = "-WRONGPASS invalid username-password pair or user is disabled.\r\n";
            } else {
                std::string hashed = compute_sha256(password);
                auto& passwords = it->second.passwords;
                if (std::find(passwords.begin(), passwords.end(), hashed) != passwords.end() || 
                    std::find(it->second.flags.begin(), it->second.flags.end(), "nopass") != it->second.flags.end()) {
                    is_authenticated = true;
                    auth_user = username;
                    response = "+OK\r\n";
                } else {
                    response = "-WRONGPASS invalid username-password pair or user is disabled.\r\n";
                }
            }
        }
    }
    else if (cmd == "ACL") {
        if (cmd_args.size() >= 2) {
            std::string subcmd = cmd_args[1];
            std::transform(subcmd.begin(), subcmd.end(), subcmd.begin(), ::toupper);
            
            if (subcmd == "WHOAMI") {
                response = "$" + std::to_string(auth_user.length()) + "\r\n" + auth_user + "\r\n";
            }
            else if (subcmd == "GETUSER" && cmd_args.size() >= 3) {
                std::string target_user = cmd_args[2];
                std::lock_guard<std::mutex> lock(users_mutex);
                auto it = users_store.find(target_user);
                if (it == users_store.end()) {
                    response = "*-1\r\n"; 
                } else {
                    std::string flags_resp = "*" + std::to_string(it->second.flags.size()) + "\r\n";
                    for(const auto& f : it->second.flags) flags_resp += "$" + std::to_string(f.length()) + "\r\n" + f + "\r\n";
                    
                    std::string pass_resp = "*" + std::to_string(it->second.passwords.size()) + "\r\n";
                    for(const auto& p : it->second.passwords) pass_resp += "$" + std::to_string(p.length()) + "\r\n" + p + "\r\n";
                    
                    response = "*4\r\n$5\r\nflags\r\n" + flags_resp + "$9\r\npasswords\r\n" + pass_resp;
                }
            }
            else if (subcmd == "SETUSER" && cmd_args.size() >= 3) {
                std::string target_user = cmd_args[2];
                std::lock_guard<std::mutex> lock(users_mutex);
                auto& user = users_store[target_user]; 
                
                for(size_t i = 3; i < cmd_args.size(); ++i) {
                    std::string arg = cmd_args[i];
                    if (arg.length() > 1 && arg[0] == '>') {
                        std::string plain_pass = arg.substr(1);
                        user.passwords.push_back(compute_sha256(plain_pass));
                        user.flags.erase(std::remove(user.flags.begin(), user.flags.end(), "nopass"), user.flags.end());
                    }
                }
                response = "+OK\r\n";
            }
        } else {
            response = "-ERR wrong number of arguments for 'acl' command\r\n";
        }
    }
    else if (cmd == "PING") {
        if (!is_replica_recv) response = "+PONG\r\n";
    } 
    else if (cmd == "ECHO" && cmd_args.size() >= 2) {
        response = "$" + std::to_string(cmd_args[1].length()) + "\r\n" + cmd_args[1] + "\r\n";
    } 
    else if (cmd == "CONFIG" && cmd_args.size() >= 3) {
        std::string subcmd = cmd_args[1];
        std::transform(subcmd.begin(), subcmd.end(), subcmd.begin(), ::toupper);
        if (subcmd == "GET") {
            std::string param = cmd_args[2];
            std::vector<std::string> res;
            if (param == "dir") res = {"dir", rdb_dir};
            else if (param == "dbfilename") res = {"dbfilename", rdb_filename};
            else if (param == "appendonly") res = {"appendonly", aof_appendonly};
            else if (param == "appenddirname") res = {"appenddirname", aof_appenddirname};
            else if (param == "appendfilename") res = {"appendfilename", aof_appendfilename};
            else if (param == "appendfsync") res = {"appendfsync", aof_appendfsync};
            response = encode_resp_array(res);
        }
    }
    else if (cmd == "KEYS" && cmd_args.size() >= 2) {
        std::lock_guard<std::mutex> lock(store_mutex);
        std::vector<std::string> keys;
        auto now = std::chrono::system_clock::now();
        
        for (auto it = kv_store.begin(); it != kv_store.end(); ) {
            auto exp_it = expiry_store.find(it->first);
            if (exp_it != expiry_store.end() && now > exp_it->second) {
                expiry_store.erase(exp_it);
                it = kv_store.erase(it); 
            } else {
                keys.push_back(it->first);
                ++it;
            }
        }
        response = encode_resp_array(keys);
    }
    else if (cmd == "INFO") {
        std::string info_data = "role:" + server_role + "\r\n";
        if (server_role == "master") {
            info_data += "master_replid:" + master_replid + "\r\n";
            info_data += "master_repl_offset:" + std::to_string(master_repl_offset) + "\r\n";
        }
        response = "$" + std::to_string(info_data.length()) + "\r\n" + info_data + "\r\n";
    }
    else if (cmd == "TYPE" && cmd_args.size() >= 2) {
        std::lock_guard<std::mutex> lock(store_mutex);
        std::string key = cmd_args[1];
        if (kv_store.count(key)) response = "+string\r\n";
        else if (list_store.count(key)) response = "+list\r\n";
        else if (stream_store.count(key)) response = "+stream\r\n";
        else if (zset_store.count(key)) response = "+zset\r\n";
        else response = "+none\r\n";
    }
    else if (cmd == "SET" && cmd_args.size() >= 3) {
        std::lock_guard<std::mutex> lock(store_mutex); 
        std::string key = cmd_args[1];
        
        kv_store[key] = cmd_args[2];
        key_versions[key]++; 

        if (cmd_args.size() >= 5 && (cmd_args[3] == "PX" || cmd_args[3] == "px")) {
            long long px_ms = std::stoll(cmd_args[4]);
            expiry_store[key] = std::chrono::system_clock::now() + std::chrono::milliseconds(px_ms);
        } else {
            expiry_store.erase(key);
        }
        is_write_cmd = true;
        response = "+OK\r\n";
    } 
    else if (cmd == "GET" && cmd_args.size() >= 2) {
        std::lock_guard<std::mutex> lock(store_mutex);
        std::string key = cmd_args[1];
        auto it = kv_store.find(key);
        
        if (it != kv_store.end()) {
            bool is_expired = false;
            auto exp_it = expiry_store.find(key);
            if (exp_it != expiry_store.end() && std::chrono::system_clock::now() > exp_it->second) {
                is_expired = true;
                kv_store.erase(it);
                expiry_store.erase(exp_it);
                key_versions[key]++; 
            }
            if (is_expired) response = "$-1\r\n"; 
            else response = "$" + std::to_string(it->second.length()) + "\r\n" + it->second + "\r\n";
        } else {
            response = "$-1\r\n";
        }
    } 
    else if (cmd == "INCR" && cmd_args.size() >= 2) {
        std::lock_guard<std::mutex> lock(store_mutex);
        std::string key = cmd_args[1];

        auto exp_it = expiry_store.find(key);
        if (exp_it != expiry_store.end() && std::chrono::system_clock::now() > exp_it->second) {
            kv_store.erase(key);
            expiry_store.erase(exp_it);
            key_versions[key]++; 
        }
        
        auto it = kv_store.find(key);
        if (it == kv_store.end()) {
            kv_store[key] = "1";
            key_versions[key]++; 
            is_write_cmd = true;
            response = ":1\r\n";
        } else {
            try {
                size_t pos;
                long long val = std::stoll(it->second, &pos);
                if (pos != it->second.length()) throw std::invalid_argument("Not integer");
                val++;
                it->second = std::to_string(val);
                key_versions[key]++; 
                is_write_cmd = true;
                response = ":" + std::to_string(val) + "\r\n";
            } catch (...) {
                response = "-ERR value is not an integer or out of range\r\n";
            }
        }
    }
    // --- Geospatial Commands ---
    else if (cmd == "GEOADD" && cmd_args.size() >= 5) {
        std::lock_guard<std::mutex> lock(store_mutex);
        std::string key = cmd_args[1];
        int added = 0;
        bool error = false;
        
        std::vector<std::pair<double, std::string>> to_add;
        
        for (size_t i = 2; i + 2 < cmd_args.size(); i += 3) {
            double lon, lat;
            try { 
                lon = std::stod(cmd_args[i]);
                lat = std::stod(cmd_args[i+1]);
            } catch (...) { 
                error = true; 
                response = "-ERR value is not a valid float\r\n";
                break;
            }
            if (lon < GEO_LONG_MIN || lon > GEO_LONG_MAX || lat < GEO_LAT_MIN || lat > GEO_LAT_MAX) {
                error = true;
                char err_buf[256];
                snprintf(err_buf, sizeof(err_buf), "-ERR invalid longitude,latitude pair %f,%f\r\n", lon, lat);
                response = std::string(err_buf);
                break;
            }
            uint64_t score_bits = encode_geohash(lon, lat);
            double score = static_cast<double>(score_bits); 
            std::string member = cmd_args[i+2];
            to_add.push_back({score, member});
        }
        
        if (!error) {
            auto& zset = zset_store[key];
            for (const auto& item : to_add) {
                double score = item.first;
                std::string member = item.second;
                auto it = zset.members.find(member);
                if (it != zset.members.end()) {
                    if (it->second != score) {
                        zset.ordered.erase({it->second, member});
                        it->second = score;
                        zset.ordered.insert({score, member});
                        is_write_cmd = true;
                    }
                } else {
                    zset.members[member] = score;
                    zset.ordered.insert({score, member});
                    added++;
                    is_write_cmd = true;
                }
            }
            if (is_write_cmd) key_versions[key]++;
            response = ":" + std::to_string(added) + "\r\n";
        }
    }
    else if (cmd == "GEOPOS" && cmd_args.size() >= 3) {
        std::lock_guard<std::mutex> lock(store_mutex);
        std::string key = cmd_args[1];
        
        if (zset_store.count(key) == 0) {
            response = "*" + std::to_string(cmd_args.size() - 2) + "\r\n";
            for (size_t i = 2; i < cmd_args.size(); ++i) response += "*-1\r\n";
        } else {
            auto& zset = zset_store[key];
            response = "*" + std::to_string(cmd_args.size() - 2) + "\r\n";
            
            for (size_t i = 2; i < cmd_args.size(); ++i) {
                std::string member = cmd_args[i];
                auto it = zset.members.find(member);
                if (it != zset.members.end()) {
                    uint64_t score_bits = static_cast<uint64_t>(it->second);
                    double lon, lat;
                    decode_geohash(score_bits, lon, lat);
                    
                    std::string lon_str = format_geopos_double(lon);
                    std::string lat_str = format_geopos_double(lat);
                    
                    response += "*2\r\n";
                    response += "$" + std::to_string(lon_str.length()) + "\r\n" + lon_str + "\r\n";
                    response += "$" + std::to_string(lat_str.length()) + "\r\n" + lat_str + "\r\n";
                } else {
                    response += "*-1\r\n";
                }
            }
        }
    }
    else if (cmd == "GEOSEARCH" && cmd_args.size() >= 8) {
        std::lock_guard<std::mutex> lock(store_mutex);
        std::string key = cmd_args[1];
        
        std::string from_mode = cmd_args[2];
        std::transform(from_mode.begin(), from_mode.end(), from_mode.begin(), ::toupper);
        
        double center_lon = 0.0, center_lat = 0.0;
        size_t next_arg_idx = 3;
        
        if (from_mode == "FROMLONLAT") {
            center_lon = std::stod(cmd_args[3]);
            center_lat = std::stod(cmd_args[4]);
            next_arg_idx = 5;
        }
        
        std::string by_mode = cmd_args[next_arg_idx];
        std::transform(by_mode.begin(), by_mode.end(), by_mode.begin(), ::toupper);
        
        double radius_m = 0.0;
        if (by_mode == "BYRADIUS") {
            double radius = std::stod(cmd_args[next_arg_idx + 1]);
            std::string unit = cmd_args[next_arg_idx + 2];
            std::transform(unit.begin(), unit.end(), unit.begin(), ::tolower);
            
            if (unit == "m") radius_m = radius;
            else if (unit == "km") radius_m = radius * 1000.0;
            else if (unit == "mi") radius_m = radius * 1609.34;
            else if (unit == "ft") radius_m = radius * 0.3048;
        }
        
        if (zset_store.count(key) == 0) {
            response = "*0\r\n";
        } else {
            auto& zset = zset_store[key];
            std::vector<std::string> ordered_results;
            
            for (const auto& item : zset.ordered) {
                uint64_t score_bits = static_cast<uint64_t>(item.first);
                std::string member = item.second;
                
                double lon, lat;
                decode_geohash(score_bits, lon, lat);
                
                double dist = calculate_distance_m(center_lon, center_lat, lon, lat);
                if (dist <= radius_m) {
                    ordered_results.push_back(member);
                }
            }
            
            response = "*" + std::to_string(ordered_results.size()) + "\r\n";
            for (const auto& member : ordered_results) {
                response += "$" + std::to_string(member.length()) + "\r\n" + member + "\r\n";
            }
        }
    }
    // --- List / Queue Commands ---
    else if (cmd == "RPUSH" && cmd_args.size() >= 3) {
        {
            std::lock_guard<std::mutex> lock(store_mutex);
            std::string key = cmd_args[1];
            auto& list = list_store[key]; 
            for (size_t i = 2; i < cmd_args.size(); ++i) list.push_back(cmd_args[i]);
            key_versions[key]++; 
            is_write_cmd = true;
            response = ":" + std::to_string(list.size()) + "\r\n";
        }
        list_cv.notify_all();
    }
    else if (cmd == "LPUSH" && cmd_args.size() >= 3) {
        {
            std::lock_guard<std::mutex> lock(store_mutex);
            std::string key = cmd_args[1];
            auto& list = list_store[key];
            for (size_t i = 2; i < cmd_args.size(); ++i) list.push_front(cmd_args[i]);
            key_versions[key]++; 
            is_write_cmd = true;
            response = ":" + std::to_string(list.size()) + "\r\n";
        }
        list_cv.notify_all();
    }
    else if (cmd == "LRANGE" && cmd_args.size() >= 4) {
        std::lock_guard<std::mutex> lock(store_mutex);
        std::string key = cmd_args[1];
        auto it = list_store.find(key);
        
        if (it == list_store.end()) { response = "*0\r\n"; } 
        else {
            const auto& list = it->second;
            long long len = list.size();
            long long start_idx = std::stoll(cmd_args[2]);
            long long stop_idx = std::stoll(cmd_args[3]);

            if (start_idx < 0) start_idx += len;
            if (start_idx < 0) start_idx = 0;
            if (stop_idx < 0) stop_idx += len;
            if (stop_idx < 0) stop_idx = 0; 
            if (stop_idx >= len) stop_idx = len - 1;
            
            if (start_idx > stop_idx || start_idx >= len) { response = "*0\r\n"; } 
            else {
                long long count = stop_idx - start_idx + 1;
                response = "*" + std::to_string(count) + "\r\n";
                for (long long i = start_idx; i <= stop_idx; ++i) {
                    response += "$" + std::to_string(list[i].length()) + "\r\n" + list[i] + "\r\n";
                }
            }
        }
    }
    else if (cmd == "LLEN" && cmd_args.size() >= 2) {
        std::lock_guard<std::mutex> lock(store_mutex);
        long long len = list_store.count(cmd_args[1]) ? list_store[cmd_args[1]].size() : 0;
        response = ":" + std::to_string(len) + "\r\n";
    }
    else if (cmd == "LPOP" && cmd_args.size() >= 2) {
        std::lock_guard<std::mutex> lock(store_mutex);
        std::string key = cmd_args[1];
        
        if (list_store.count(key) == 0 || list_store[key].empty()) {
            response = (cmd_args.size() == 2) ? "$-1\r\n" : "*-1\r\n"; 
        } else {
            auto& list = list_store[key];
            if (cmd_args.size() == 2) {
                std::string val = list.front(); list.pop_front();
                key_versions[key]++; 
                is_write_cmd = true;
                response = "$" + std::to_string(val.length()) + "\r\n" + val + "\r\n";
            } else {
                long long count = std::stoll(cmd_args[2]);
                long long actual_count = std::min(count, static_cast<long long>(list.size()));
                if (actual_count > 0) { key_versions[key]++; is_write_cmd = true; }
                
                response = "*" + std::to_string(actual_count) + "\r\n";
                for (long long i = 0; i < actual_count; ++i) {
                    std::string val = list.front(); list.pop_front();
                    response += "$" + std::to_string(val.length()) + "\r\n" + val + "\r\n";
                }
            }
        }
    }
    else if (cmd == "BLPOP" && cmd_args.size() >= 3) {
        double timeout = std::stod(cmd_args.back());
        std::vector<std::string> keys(cmd_args.begin() + 1, cmd_args.end() - 1);
        
        std::unique_lock<std::mutex> lock(store_mutex);
        auto check_keys = [&]() {
            for (const auto& k : keys) { if (list_store.count(k) && !list_store[k].empty()) return true; }
            return false;
        };
        
        bool success = (timeout == 0) ? (list_cv.wait(lock, check_keys), true) : 
                       list_cv.wait_for(lock, std::chrono::milliseconds(static_cast<long long>(timeout * 1000)), check_keys);
        
        if (success) {
            for (const auto& k : keys) {
                if (list_store.count(k) && !list_store[k].empty()) {
                    std::string val = list_store[k].front(); list_store[k].pop_front();
                    key_versions[k]++; 
                    is_write_cmd = true;
                    response = "*2\r\n$" + std::to_string(k.length()) + "\r\n" + k + "\r\n$" + std::to_string(val.length()) + "\r\n" + val + "\r\n";
                    break;
                }
            }
        } else { response = "*-1\r\n"; }
    }
    // --- Sorted Sets ---
    else if (cmd == "ZADD" && cmd_args.size() >= 4) {
        std::lock_guard<std::mutex> lock(store_mutex);
        std::string key = cmd_args[1];
        auto& zset = zset_store[key];
        int added = 0;
        
        for (size_t i = 2; i + 1 < cmd_args.size(); i += 2) {
            double score;
            try { score = std::stod(cmd_args[i]); } catch (...) { continue; }
            std::string member = cmd_args[i+1];

            auto it = zset.members.find(member);
            if (it != zset.members.end()) {
                if (it->second != score) {
                    zset.ordered.erase({it->second, member});
                    it->second = score;
                    zset.ordered.insert({score, member});
                    is_write_cmd = true;
                }
            } else {
                zset.members[member] = score;
                zset.ordered.insert({score, member});
                added++;
                is_write_cmd = true;
            }
        }
        
        if (is_write_cmd) key_versions[key]++;
        response = ":" + std::to_string(added) + "\r\n";
    }
    else if (cmd == "ZRANK" && cmd_args.size() >= 3) {
        std::lock_guard<std::mutex> lock(store_mutex);
        std::string key = cmd_args[1];
        std::string member = cmd_args[2];

        if (zset_store.count(key) == 0 || zset_store[key].members.count(member) == 0) {
            response = "$-1\r\n";
        } else {
            auto& zset = zset_store[key];
            double score = zset.members[member];
            auto it = zset.ordered.find({score, member});
            long rank = std::distance(zset.ordered.begin(), it);
            response = ":" + std::to_string(rank) + "\r\n";
        }
    }
    else if (cmd == "ZRANGE" && cmd_args.size() >= 4) {
        std::lock_guard<std::mutex> lock(store_mutex);
        std::string key = cmd_args[1];

        if (zset_store.count(key) == 0) { 
            response = "*0\r\n"; 
        } else {
            auto& zset = zset_store[key];
            long long len = zset.ordered.size();
            long long start_idx = std::stoll(cmd_args[2]);
            long long stop_idx = std::stoll(cmd_args[3]);

            if (start_idx < 0) start_idx += len;
            if (start_idx < 0) start_idx = 0;
            if (stop_idx < 0) stop_idx += len;
            if (stop_idx < 0) stop_idx = 0; 
            if (stop_idx >= len) stop_idx = len - 1;
            
            if (start_idx > stop_idx || start_idx >= len) { 
                response = "*0\r\n"; 
            } else {
                long long count = stop_idx - start_idx + 1;
                response = "*" + std::to_string(count) + "\r\n";
                
                auto it = zset.ordered.begin();
                std::advance(it, start_idx);
                for (long long i = 0; i < count; ++i, ++it) {
                    response += "$" + std::to_string(it->second.length()) + "\r\n" + it->second + "\r\n";
                }
            }
        }
    }
    else if (cmd == "ZCARD" && cmd_args.size() >= 2) {
        std::lock_guard<std::mutex> lock(store_mutex);
        std::string key = cmd_args[1];
        long long count = zset_store.count(key) ? zset_store[key].ordered.size() : 0;
        response = ":" + std::to_string(count) + "\r\n";
    }
    else if (cmd == "ZSCORE" && cmd_args.size() >= 3) {
        std::lock_guard<std::mutex> lock(store_mutex);
        std::string key = cmd_args[1];
        std::string member = cmd_args[2];

        if (zset_store.count(key) == 0 || zset_store[key].members.count(member) == 0) {
            response = "$-1\r\n";
        } else {
            double score = zset_store[key].members[member];
            std::ostringstream oss; oss << score;
            std::string score_str = oss.str();
            response = "$" + std::to_string(score_str.length()) + "\r\n" + score_str + "\r\n";
        }
    }
    else if (cmd == "ZREM" && cmd_args.size() >= 3) {
        std::lock_guard<std::mutex> lock(store_mutex);
        std::string key = cmd_args[1];
        
        if (zset_store.count(key) == 0) {
            response = ":0\r\n";
        } else {
            auto& zset = zset_store[key];
            int removed = 0;
            for (size_t i = 2; i < cmd_args.size(); ++i) {
                std::string member = cmd_args[i];
                auto it = zset.members.find(member);
                if (it != zset.members.end()) {
                    zset.ordered.erase({it->second, member});
                    zset.members.erase(it);
                    removed++;
                }
            }
            if (removed > 0) {
                key_versions[key]++;
                is_write_cmd = true;
            }
            response = ":" + std::to_string(removed) + "\r\n";
        }
    }
    // --- Streams ---
    else if (cmd == "XADD" && cmd_args.size() >= 5) {
        {
            std::lock_guard<std::mutex> lock(store_mutex);
            std::string key = cmd_args[1];
            auto& stream = stream_store[key];
            ParsedStreamID parsed_id = parse_stream_id_for_xadd(cmd_args[2], stream);
            
            if (!parsed_id.is_valid) { response = parsed_id.error_msg; } 
            else {
                std::vector<std::string> kv_pairs;
                for (size_t i = 3; i < cmd_args.size(); ++i) kv_pairs.push_back(cmd_args[i]);
                stream[parsed_id.id] = kv_pairs;
                key_versions[key]++; 
                is_write_cmd = true;
                std::string final_id = parsed_id.id.to_string();
                response = "$" + std::to_string(final_id.length()) + "\r\n" + final_id + "\r\n";
            }
        }
        stream_cv.notify_all(); 
    }
    else if (cmd == "XRANGE" && cmd_args.size() >= 4) {
        std::lock_guard<std::mutex> lock(store_mutex);
        std::string key = cmd_args[1];
        if (stream_store.count(key) == 0) { response = "*0\r\n"; } 
        else {
            auto& stream = stream_store[key];
            StreamID start_id = parse_xrange_id(cmd_args[2], false);
            StreamID end_id = parse_xrange_id(cmd_args[3], true);
            
            std::vector<std::pair<StreamID, std::vector<std::string>>> results;
            auto it = stream.lower_bound(start_id);
            while (it != stream.end() && it->first <= end_id) { results.push_back(*it); ++it; }
            
            response = "*" + std::to_string(results.size()) + "\r\n";
            for (const auto& entry : results) {
                response += "*2\r\n";
                std::string id_str = entry.first.to_string();
                response += "$" + std::to_string(id_str.length()) + "\r\n" + id_str + "\r\n*" + std::to_string(entry.second.size()) + "\r\n";
                for (const auto& kv : entry.second) response += "$" + std::to_string(kv.length()) + "\r\n" + kv + "\r\n";
            }
        }
    }
    else if (cmd == "XREAD") {
        bool is_blocking = false; long long block_timeout = 0; size_t streams_idx = 1;
        std::string arg1 = cmd_args.size() > 1 ? cmd_args[1] : ""; std::transform(arg1.begin(), arg1.end(), arg1.begin(), ::toupper);
        if (arg1 == "BLOCK") { is_blocking = true; block_timeout = std::stoll(cmd_args[2]); streams_idx = 3; }
        std::string streams_arg = cmd_args.size() > streams_idx ? cmd_args[streams_idx] : ""; std::transform(streams_arg.begin(), streams_arg.end(), streams_arg.begin(), ::toupper);
        
        if (streams_arg == "STREAMS") {
            size_t num_keys = (cmd_args.size() - streams_idx - 1) / 2;
            std::vector<std::string> keys; std::vector<StreamID> target_ids;
            std::unique_lock<std::mutex> lock(store_mutex);
            
            for (size_t i = 0; i < num_keys; ++i) {
                std::string k = cmd_args[streams_idx + 1 + i];
                std::string id_str = cmd_args[streams_idx + 1 + num_keys + i];
                keys.push_back(k);
                
                if (id_str == "$") {
                    target_ids.push_back((stream_store.count(k) && !stream_store[k].empty()) ? stream_store[k].rbegin()->first : StreamID{0, 0});
                } else {
                    size_t dash_pos = id_str.find('-');
                    target_ids.push_back((dash_pos == std::string::npos) ? StreamID{std::stoull(id_str), 0} : StreamID{std::stoull(id_str.substr(0, dash_pos)), std::stoull(id_str.substr(dash_pos + 1))});
                }
            }

            auto check_data = [&]() {
                for (size_t i = 0; i < keys.size(); ++i) {
                    if (stream_store.count(keys[i]) && stream_store[keys[i]].upper_bound(target_ids[i]) != stream_store[keys[i]].end()) return true;
                }
                return false;
            };

            bool has_data = check_data();
            if (!has_data && is_blocking) {
                if (block_timeout == 0) { stream_cv.wait(lock, check_data); has_data = true; } 
                else { has_data = stream_cv.wait_for(lock, std::chrono::milliseconds(block_timeout), check_data); }
            }

            if (has_data) {
                int num_streams_with_data = 0; std::string streams_response = "";
                for (size_t i = 0; i < keys.size(); ++i) {
                    if (stream_store.count(keys[i])) {
                        auto it = stream_store[keys[i]].upper_bound(target_ids[i]);
                        if (it != stream_store[keys[i]].end()) {
                            num_streams_with_data++;
                            streams_response += "*2\r\n$" + std::to_string(keys[i].length()) + "\r\n" + keys[i] + "\r\n";
                            int num_entries = 0; std::string entries_response = "";
                            while (it != stream_store[keys[i]].end()) {
                                num_entries++;
                                std::string id_str = it->first.to_string();
                                entries_response += "*2\r\n$" + std::to_string(id_str.length()) + "\r\n" + id_str + "\r\n*" + std::to_string(it->second.size()) + "\r\n";
                                for (const auto& kv : it->second) entries_response += "$" + std::to_string(kv.length()) + "\r\n" + kv + "\r\n";
                                ++it;
                            }
                            streams_response += "*" + std::to_string(num_entries) + "\r\n" + entries_response;
                        }
                    }
                }
                response = "*" + std::to_string(num_streams_with_data) + "\r\n" + streams_response;
            } else { response = "*-1\r\n"; }
        } else { response = "-ERR syntax error\r\n"; }
    }
    // --- Replication Details ---
    else if (cmd == "REPLCONF") {
        if (cmd_args.size() >= 3) {
            std::string sub = cmd_args[1];
            std::transform(sub.begin(), sub.end(), sub.begin(), ::toupper);
            if (sub == "ACK") {
                uint64_t offset = std::stoull(cmd_args[2]);
                {
                    std::lock_guard<std::mutex> lock(replicas_mutex);
                    replicas[client_fd] = offset;
                }
                wait_cv.notify_all();
                return ""; 
            }
        }
        response = "+OK\r\n";
    }
    else if (cmd == "PSYNC") {
        std::string res = "+FULLRESYNC " + master_replid + " " + std::to_string(master_repl_offset) + "\r\n";
        write(client_fd, res.c_str(), res.length());

        std::string empty_rdb_hex = "524544495330303131fa0972656469732d76657205372e322e30fa0a72656469732d62697473c040fa056374696d65c26d08bc65fa08757365642d6d656dc2b0c41000fa08616f662d62617365c000fff06e3bfec0ff5aa2";
        std::string empty_rdb;
        for (size_t i = 0; i < empty_rdb_hex.length(); i += 2) {
            empty_rdb.push_back(static_cast<char>(std::stoi(empty_rdb_hex.substr(i, 2), nullptr, 16)));
        }

        std::string rdb_response = "$" + std::to_string(empty_rdb.length()) + "\r\n" + empty_rdb;
        write(client_fd, rdb_response.c_str(), rdb_response.length());

        {
            std::lock_guard<std::mutex> lock(replicas_mutex);
            replicas[client_fd] = 0; 
        }
        return ""; 
    }
    else if (cmd == "WAIT") {
        long numreplicas = std::stoll(cmd_args[1]);
        long timeout_ms = std::stoll(cmd_args[2]);

        std::unique_lock<std::mutex> lock(replicas_mutex);
        if (master_repl_offset == 0 || replicas.empty()) {
            return ":" + std::to_string(replicas.size()) + "\r\n";
        }

        std::string getack = "*3\r\n$8\r\nREPLCONF\r\n$6\r\nGETACK\r\n$1\r\n*\r\n";
        for (auto& pair : replicas) {
            write(pair.first, getack.c_str(), getack.length());
        }

        auto check_condition = [&]() {
            int ack_count = 0;
            for (auto& pair : replicas) {
                if (pair.second >= master_repl_offset) ack_count++;
            }
            return ack_count >= numreplicas;
        };

        if (timeout_ms > 0) {
            wait_cv.wait_for(lock, std::chrono::milliseconds(timeout_ms), check_condition);
        } else {
            wait_cv.wait(lock, check_condition);
        }

        int ack_count = 0;
        for (auto& pair : replicas) {
            if (pair.second >= master_repl_offset) ack_count++;
        }
        return ":" + std::to_string(ack_count) + "\r\n";
    }
    else if (response.empty()) { 
        response = "-ERR unknown command\r\n"; 
    }

    // --- Core Operations Triggers (AOF and Replication) ---

    if (is_write_cmd) {
        if (aof_appendonly == "yes" && !is_aof_replay && aof_file.is_open()) {
            std::string aof_payload = encode_resp_array(cmd_args);
            aof_file.write(aof_payload.c_str(), aof_payload.length());
            aof_file.flush(); 
        }

        if (server_role == "master" && !is_replica_recv) {
            propagate(cmd_args);
        }
    }
    
    return response;
}

// --- Connection Handlers ---

void handle_client(int client_fd) {
    char buffer[1024];
    std::string recv_buffer;
    
    bool in_transaction = false;
    std::vector<std::vector<std::string>> tx_queue;
    std::unordered_map<std::string, uint64_t> watched_keys;

    // Local Connection Auth State
    bool is_authenticated = false;
    std::string auth_user = "";
    
    {
        std::lock_guard<std::mutex> lock(users_mutex);
        auto it = users_store.find("default");
        if (it != users_store.end() && std::find(it->second.flags.begin(), it->second.flags.end(), "nopass") != it->second.flags.end()) {
            is_authenticated = true;
            auth_user = "default";
        }
    }

    while (true) {
        ssize_t bytes_read = read(client_fd, buffer, sizeof(buffer));
        if (bytes_read <= 0) {
            close(client_fd);
            std::lock_guard<std::mutex> lock(replicas_mutex);
            replicas.erase(client_fd);
            return; 
        }
        
        recv_buffer.append(buffer, bytes_read);

        while (!recv_buffer.empty()) {
            auto [args, consumed] = parse_single_resp(recv_buffer);
            if (consumed == 0) break; 
            
            std::string cmd = args[0];
            std::transform(cmd.begin(), cmd.end(), cmd.begin(), ::toupper);
            std::string final_response;

            if (!is_authenticated && cmd != "AUTH") {
                final_response = "-NOAUTH Authentication required.\r\n";
            }
            else if (cmd == "WATCH") {
                if (in_transaction) { final_response = "-ERR WATCH inside MULTI is not allowed\r\n"; } 
                else {
                    std::lock_guard<std::mutex> lock(store_mutex);
                    for (size_t i = 1; i < args.size(); ++i) watched_keys[args[i]] = key_versions[args[i]];
                    final_response = "+OK\r\n";
                }
            }
            else if (cmd == "UNWATCH") { watched_keys.clear(); final_response = "+OK\r\n"; }
            else if (cmd == "MULTI") { in_transaction = true; final_response = "+OK\r\n"; } 
            else if (cmd == "EXEC") {
                if (!in_transaction) { final_response = "-ERR EXEC without MULTI\r\n"; } 
                else {
                    bool is_dirty = false;
                    {
                        std::lock_guard<std::mutex> lock(store_mutex);
                        for (const auto& wk : watched_keys) {
                            if (key_versions[wk.first] != wk.second) { is_dirty = true; break; }
                        }
                    }
                    if (is_dirty) { final_response = "*-1\r\n"; } 
                    else {
                        final_response = "*" + std::to_string(tx_queue.size()) + "\r\n";
                        for (const auto& queued_args : tx_queue) final_response += process_command(queued_args, client_fd, false, false, is_authenticated, auth_user);
                    }
                    in_transaction = false; tx_queue.clear(); watched_keys.clear();
                }
            } 
            else if (cmd == "DISCARD") {
                if (!in_transaction) { final_response = "-ERR DISCARD without MULTI\r\n"; } 
                else { in_transaction = false; tx_queue.clear(); watched_keys.clear(); final_response = "+OK\r\n"; }
            } 
            else if (in_transaction) { tx_queue.push_back(args); final_response = "+QUEUED\r\n"; } 
            else { final_response = process_command(args, client_fd, false, false, is_authenticated, auth_user); }

            if (!final_response.empty()) {
                write(client_fd, final_response.c_str(), final_response.length());
            }
            recv_buffer.erase(0, consumed);
        }
    }
}

// Background thread executed when booting up as a replica
void replica_handshake(std::string host, int port, int my_port) {
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in serv_addr;
    serv_addr.sin_family = AF_INET;
    serv_addr.sin_port = htons(port);
    
    if (host == "localhost") host = "127.0.0.1";
    inet_pton(AF_INET, host.c_str(), &serv_addr.sin_addr);

    if (connect(sock, (struct sockaddr*)&serv_addr, sizeof(serv_addr)) < 0) {
        std::cerr << "Replica failed to connect to master\n"; return;
    }

    std::string buffer;
    auto read_more = [&]() {
        char buf[1024]; int n = read(sock, buf, sizeof(buf));
        if (n > 0) buffer.append(buf, n);
        return n > 0;
    };
    auto wait_for_newline = [&]() {
        while (buffer.find("\r\n") == std::string::npos) { if (!read_more()) return false; }
        buffer.erase(0, buffer.find("\r\n") + 2);
        return true;
    };

    // 1. PING
    std::string ping_cmd = "*1\r\n$4\r\nPING\r\n";
    send(sock, ping_cmd.c_str(), ping_cmd.length(), 0);
    wait_for_newline();

    // 2. REPLCONF listening-port
    std::string port_str = std::to_string(my_port);
    std::string replconf1 = "*3\r\n$8\r\nREPLCONF\r\n$14\r\nlistening-port\r\n$" + std::to_string(port_str.length()) + "\r\n" + port_str + "\r\n";
    send(sock, replconf1.c_str(), replconf1.length(), 0);
    wait_for_newline();

    // 3. REPLCONF capa psync2
    std::string replconf2 = "*3\r\n$8\r\nREPLCONF\r\n$4\r\ncapa\r\n$6\r\npsync2\r\n";
    send(sock, replconf2.c_str(), replconf2.length(), 0);
    wait_for_newline();

    // 4. PSYNC
    std::string psync = "*3\r\n$5\r\nPSYNC\r\n$1\r\n?\r\n$2\r\n-1\r\n";
    send(sock, psync.c_str(), psync.length(), 0);
    
    while (buffer.find("\r\n") == std::string::npos) { if (!read_more()) return; }
    buffer.erase(0, buffer.find("\r\n") + 2);

    // Read and ignore the RDB File
    while (buffer.find("\r\n") == std::string::npos) { if (!read_more()) return; }
    size_t rdb_header_end = buffer.find("\r\n");
    int rdb_len = std::stoi(buffer.substr(1, rdb_header_end - 1));
    buffer.erase(0, rdb_header_end + 2);

    while (buffer.length() < rdb_len) { if (!read_more()) return; }
    buffer.erase(0, rdb_len); // Skip binary payload

    // 5. Handshake Complete: Listen for continuous stream of propagated commands
    uint64_t processed_offset = 0;
    bool dummy_auth = true; std::string dummy_user = "default";

    while (true) {
        if (buffer.empty()) { if (!read_more()) break; }

        auto [args, consumed] = parse_single_resp(buffer);
        if (consumed == 0) { if (!read_more()) break; continue; }

        std::string cmd = args[0];
        std::transform(cmd.begin(), cmd.end(), cmd.begin(), ::toupper);

        if (cmd == "REPLCONF" && args.size() >= 3) {
            std::string subcmd = args[1];
            std::transform(subcmd.begin(), subcmd.end(), subcmd.begin(), ::toupper);
            if (subcmd == "GETACK") {
                std::string ack_resp = "*3\r\n$8\r\nREPLCONF\r\n$3\r\nACK\r\n$" + std::to_string(std::to_string(processed_offset).length()) + "\r\n" + std::to_string(processed_offset) + "\r\n";
                send(sock, ack_resp.c_str(), ack_resp.length(), 0);
            }
        } 
        else if (cmd != "PING") {
            process_command(args, sock, true, false, dummy_auth, dummy_user);
        }

        processed_offset += consumed;
        buffer.erase(0, consumed);
    }
}

// --- Main Initialization ---

int main(int argc, char** argv) {
    int server_port = 6379;
    std::string master_host = "";
    int master_port = 0;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--port" && i + 1 < argc) {
            server_port = std::stoi(argv[++i]);
        } else if (arg == "--dir" && i + 1 < argc) {
            rdb_dir = argv[++i];
        } else if (arg == "--dbfilename" && i + 1 < argc) {
            rdb_filename = argv[++i];
        } else if (arg == "--appendonly" && i + 1 < argc) {
            aof_appendonly = argv[++i];
        } else if (arg == "--appenddirname" && i + 1 < argc) {
            aof_appenddirname = argv[++i];
        } else if (arg == "--appendfilename" && i + 1 < argc) {
            aof_appendfilename = argv[++i];
        } else if (arg == "--appendfsync" && i + 1 < argc) {
            aof_appendfsync = argv[++i];
        } else if (arg == "--replicaof" && i + 1 < argc) {
            server_role = "slave";
            std::string val1 = argv[++i];
            size_t space_pos = val1.find(' ');
            if (space_pos != std::string::npos) {
                master_host = val1.substr(0, space_pos);
                master_port = std::stoi(val1.substr(space_pos + 1));
            } else {
                master_host = val1;
                if (i + 1 < argc) master_port = std::stoi(argv[++i]);
            }
        }
    }

    load_rdb();
    init_aof();

    int server_fd = socket(AF_INET, SOCK_STREAM, 0);
    int reuse = 1; setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));

    struct sockaddr_in server_addr;
    server_addr.sin_family = AF_INET;
    server_addr.sin_addr.s_addr = INADDR_ANY;
    server_addr.sin_port = htons(server_port); 

    if (bind(server_fd, (struct sockaddr *) &server_addr, sizeof(server_addr)) != 0) {
        std::cerr << "Failed to bind to port " << server_port << "\n"; return 1;
    }

    listen(server_fd, 5);
    std::cout << "Redis server listening on port " << server_port << "...\n";

    if (server_role == "slave") {
        std::thread(replica_handshake, master_host, master_port, server_port).detach();
    }

    while (true) {
        struct sockaddr_in client_addr; int client_addr_len = sizeof(client_addr);
        int client_fd = accept(server_fd, (struct sockaddr *) &client_addr, (socklen_t *) &client_addr_len);
        if (client_fd < 0) continue; 
        std::thread(handle_client, client_fd).detach();
    }

    close(server_fd); return 0;
}