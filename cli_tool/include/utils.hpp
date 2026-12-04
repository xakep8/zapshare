#pragma once
#include <optional>
#define CPPHTTPLIB_OPENSSL_SUPPORT

#include <asio.hpp>
#include <filesystem>
#include <iomanip>
#include <iostream>
#include <random>
#include <string>

#include "json/json.hpp"
#include "net/httplib.h"
#include "types.h"

using json = nlohmann::json;
using asio::ip::udp;

namespace Utils {

constexpr size_t DEFAULT_PORT = 5173;

inline const char* get_env(const char* key) {
    const char* value = std::getenv(key);
    if (!value) {
        throw std::runtime_error(std::string("Missing environment variable: ") +
                                 key);
    }
    return value;
}

inline const char* central_server_url() {
    return get_env("CENTRAL_SERVER_URL");
}

inline Transfer_t transfer_metadata_from_json(const json& data) {
    Transfer_t t;
    t.id = data["id"];

    // Unpack sender_ip (Format: PublicIP;LocalIP:LocalPort)
    std::string raw_ip = data["sender_ip"];
    size_t semi = raw_ip.find(';');
    if (semi != std::string::npos) {
        t.sender_ip = raw_ip.substr(0, semi);
        std::string local_part = raw_ip.substr(semi + 1);
        size_t colon = local_part.find(':');
        if (colon != std::string::npos) {
            t.sender_local_ip = local_part.substr(0, colon);
            t.sender_local_port = std::stoi(local_part.substr(colon + 1));
        } else {
            t.sender_local_ip = local_part;
            t.sender_local_port = DEFAULT_PORT;
        }
    } else {
        t.sender_ip = raw_ip;
        t.sender_local_ip = "";
        t.sender_local_port = 0;
    }

    t.sender_port = data["sender_port"];
    // Fallback or explicit fields if server supports them in future
    if (t.sender_local_ip.empty()) {
        t.sender_local_ip =
            data.contains("sender_local_ip") ? data["sender_local_ip"] : "";
        t.sender_local_port = data.contains("sender_local_port")
                                  ? data["sender_local_port"].get<uint32_t>()
                                  : 0;
    }

    t.protocol = data["protocol"];
    t.file_name = data["file_name"];
    t.file_size = data["file_size"];
    t.file_hash = data["file_hash"];
    t.token = data["token"];
    return t;
}

inline bool check_file_exists(const std::string_view& filepath) {
    std::filesystem::path file{filepath};
    return std::filesystem::exists(file);
}

inline bool post_offer(const json& message, const std::string& secret) {
    httplib::Client client(central_server_url());
    const std::string url = "/signal/" + secret + "/offer";
    if (auto res = client.Post(url, message.dump(), "application/json")) {
        return res->status == httplib::StatusCode::OK_200;
    } else {
        return false;
    }
}

inline std::optional<json> get_offer(const std::string& secret) {
    httplib::Client client(central_server_url());
    const std::string url = "/signal/" + secret + "/offer";
    auto res = client.Get(url);
    if (!res) {
        throw std::runtime_error("Offer request failed: " +
                                 httplib::to_string(res.error()));
    }
    if (res->status == httplib::StatusCode::OK_200) {
        return json::parse(res->body);
    }
    if (res->status == httplib::StatusCode::NoContent_204) {
        return std::nullopt;
    }
    throw std::runtime_error("Unexpected offer response: HTTP " +
                             std::to_string(res->status));
}

inline bool post_answer(const json& message, const std::string& secret) {
    httplib::Client client(central_server_url());
    const std::string url = "/signal/" + secret + "/answer";
    if (auto res = client.Post(url, message.dump(), "application/json")) {
        return res->status == httplib::StatusCode::OK_200;
    } else {
        return false;
    }
}

inline std::optional<json> get_answer(const std::string& secret) {
    httplib::Client client(central_server_url());
    const std::string url = "/signal/" + secret + "/answer";
    auto res = client.Get(url);
    if (!res) {
        throw std::runtime_error("Answer request failed: " +
                                 httplib::to_string(res.error()));
    }
    if (res->status == httplib::StatusCode::OK_200) {
        return json::parse(res->body);
    }
    if (res->status == httplib::StatusCode::NoContent_204) {
        return std::nullopt;
    }
    throw std::runtime_error("Unexpected answer response: HTTP " +
                             std::to_string(res->status));
}

inline Transfer_t get_transfer_metadata(const std::string_view& secret) {
    httplib::Client client(central_server_url());
    const std::string url = "/getfile/" + std::string(secret);
    if (auto res = client.Get(url)) {
        return transfer_metadata_from_json(json::parse(res->body));
    }
    throw std::runtime_error(
        "[GET TRANSFER METADATA] Error getting metadata for the transfer");
}

// Generate a UUID v4 token (RFC 4122) using std::random_device
inline std::string generate_uuid_token() {
    std::random_device rd;
    std::mt19937 gen(rd());
    std::uniform_int_distribution<uint32_t> dis32(0, 0xFFFFFFFF);
    auto rnd32 = [&]() { return dis32(gen); };

    uint32_t d0 = rnd32();
    uint16_t d1 = static_cast<uint16_t>(rnd32() & 0xFFFF);
    uint16_t d2 =
        static_cast<uint16_t>((rnd32() & 0x0FFF) | 0x4000);  // version 4
    uint16_t d3 =
        static_cast<uint16_t>((rnd32() & 0x3FFF) | 0x8000);  // variant 10xxxxxx
    uint64_t d4_hi = rnd32();
    uint64_t d4_lo = rnd32();

    std::ostringstream oss;
    oss << std::hex << std::nouppercase << std::setfill('0') << std::setw(8)
        << d0 << "-" << std::setw(4) << d1 << "-" << std::setw(4) << d2 << "-"
        << std::setw(4) << d3 << "-" << std::setw(8)
        << static_cast<uint32_t>(d4_hi) << std::setw(8)
        << static_cast<uint32_t>(d4_lo);
    return oss.str();
}

// Register transfer metadata with rendezvous server
inline void register_transfer(const Transfer_t& t) {
    httplib::Client client(central_server_url());

    // Pack Local IP into sender_ip for legacy server compatibility
    std::string packed_ip = t.sender_ip;
    if (!t.sender_local_ip.empty()) {
        packed_ip +=
            ";" + t.sender_local_ip + ":" + std::to_string(t.sender_local_port);
    }

    json payload = {{"id", t.id},
                    {"sender_ip", packed_ip},
                    {"sender_port", t.sender_port},
                    {"sender_local_ip", t.sender_local_ip},
                    {"sender_local_port", t.sender_local_port},
                    {"protocol", t.protocol},
                    {"file_name", t.file_name},
                    {"file_size", t.file_size},
                    {"file_hash", t.file_hash},
                    {"token", t.token}};
    client.Post("/register", payload.dump(), "application/json");
}
}  // namespace Utils
