#pragma once

#include <array>
#include <asio.hpp>
#include <cstdint>
#include <fstream>
#include <string>

#include "crypto/session_crypto.hpp"
#include "session_crypto_context.hpp"
#include "types.h"

using asio::ip::udp;

class Client {
   public:
    enum class State : uint8_t {
        Idle,
        WaitingHello,
        Receiving,
        Closed,
        Failed
    };
    using SendBytes = std::function<void(std::string_view)>;

    Client() = delete;

    explicit Client(const std::string& token,
                    const std::string& output_filename,
                    Transfer_t transferMetadata, SendBytes sendBytes);

    ~Client() = default;

    void start();
    void handle_packet(const std::string& data);
    State getState() const;
    void setState(State state);
    void waitUntilClosed() const;
    bool is_closed() const;

   private:
    void handleHandshakePacket(const std::string& data);
    void handleControlPacket(const std::string& data);
    bool send_ack(uint64_t next_offset);

    std::string build_get_request() const;
    std::string build_ack(uint64_t next_offset) const;

    std::string m_token;
    std::string m_output_filename;

    Transfer_t m_transfer_data;
    SessionCryptoContext m_crypto;
    EphemeralKeyPair m_receiverEphemeral;

    uint64_t m_current_offset = 0;
    SendBytes m_sendBytes;
    std::atomic<State> m_state{State::Idle};
    std::ofstream m_outputStream;
};
