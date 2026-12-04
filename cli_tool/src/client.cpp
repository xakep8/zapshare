#include "client.hpp"

#include <asio.hpp>
#include <atomic>
#include <fstream>
#include <iostream>
#include <string>

#include "crypto.hpp"
#include "crypto/session_crypto.hpp"
#include "types.h"
#include "v1/common.pb.h"
#include "v1/control.pb.h"
#include "v1/handshake.pb.h"

namespace {

std::string sign_client_hello_transcript(
    const zapshare::v1::ClientHello& hello,
    const IdentityKeyPair& receiver_identity) {
    std::string transcript = "";
    transcript += "client_hello";
    transcript += std::to_string(hello.version());
    transcript += hello.transfer_id();
    transcript += hello.token();
    transcript += hello.receiver_nonce();
    const auto& identity = hello.receiver_identity();
    transcript += identity.long_term_public_key();
    transcript += identity.ephemeral_public_key();
    return sign(transcript, receiver_identity);
}

std::string build_server_hello_transcript(
    const zapshare::v1::ServerHello& hello) {
    std::string transcript;
    transcript += "server_hello";
    transcript += std::to_string(hello.version());
    transcript += hello.transfer_id();
    transcript += hello.sender_nonce();

    const auto& identity = hello.sender_identity();
    transcript += identity.long_term_public_key();
    transcript += identity.ephemeral_public_key();

    return transcript;
}

bool validate_server_hello(const zapshare::v1::ServerHello& server_hello,
                           const std::string& token) {
    if (server_hello.version() != zapshare::v1::PROTOCOL_VERSION_1)
        return false;
    if (server_hello.transfer_id() != token) return false;

    if (server_hello.sender_nonce().empty()) return false;

    if (server_hello.sender_identity().ephemeral_public_key().empty())
        return false;

    if (server_hello.sender_identity().long_term_public_key().empty())
        return false;

    if (server_hello.sender_signature().empty()) return false;

    return true;
}

}  // namespace

Client::Client(const std::string& token, const std::string& output_filename,
               Transfer_t transferMetadata, SendBytes sendBytes)
    : m_token(token),
      m_output_filename(output_filename),
      m_transfer_data(transferMetadata),
      m_sendBytes(std::move(sendBytes)) {}

std::string Client::build_get_request() const {
    // Get File
    zapshare::v1::ControlPacket control_packet;
    auto* get_request = control_packet.mutable_get();

    get_request->set_transfer_id(m_token);

    std::string get_bytes;
    control_packet.SerializeToString(&get_bytes);
    return get_bytes;
}

std::string Client::build_ack(uint64_t next_offset) const {
    zapshare::v1::ControlPacket ack_packet;
    auto* ack = ack_packet.mutable_ack();
    ack->set_transfer_id(m_token);
    ack->set_next_offset(next_offset);

    std::string bytes;
    if (!ack_packet.SerializeToString(&bytes)) {
        std::cerr << "SerializeToString failed!\n";
        return "";
    }
    return bytes;
}

bool Client::send_ack(uint64_t next_offset) {
    std::string ack_bytes = build_ack(next_offset);
    std::string encrypted_request = m_crypto.encrypt_outgoing(ack_bytes);
    m_sendBytes(encrypted_request);
    return true;
}

void Client::handleHandshakePacket(const std::string& data) {
    zapshare::v1::HandshakePacket response;
    response.ParseFromString(data);
    const auto& serverHello = response.server_hello();
    if (!validate_server_hello(serverHello, m_token)) {
        setState(State::Failed);
        std::cerr << "Invalid Sender Reponse!\n";
        return;
    }

    const std::string transcript = build_server_hello_transcript(serverHello);

    if (!verify_signature(
            transcript, serverHello.sender_signature(),
            serverHello.sender_identity().long_term_public_key())) {
        setState(State::Failed);
        std::cerr << "Invalid Sender Identity!\n";
        return;
    }
    SessionKeys keys = derive_client_keys(
        m_receiverEphemeral,
        serverHello.sender_identity().ephemeral_public_key());
    m_crypto.set_session_keys(keys);

    m_outputStream.open(m_output_filename, std::ios::binary);
    if (!m_outputStream) {
        std::cerr << "Failed to open output file\n";
        setState(State::Failed);
        return;
    }

    const std::string getRequest = build_get_request();
    const std::string encryptedRequest = m_crypto.encrypt_outgoing(getRequest);
    setState(State::Receiving);
    m_sendBytes(encryptedRequest);
}

void Client::handleControlPacket(const std::string& data) {
    std::string decryptedRequest;
    if (!m_crypto.decrypt_incoming(data, &decryptedRequest)) {
        setState(State::Failed);
        std::cerr << "Failed to decrypt ControlPacket\n";
        return;
    }
    zapshare::v1::ControlPacket chunk;
    if (!chunk.ParseFromString(decryptedRequest)) {
        setState(State::Failed);
        std::cerr << "Failed to parse ControlPacket\n";
        return;
    }
    if (chunk.has_data()) {
        const auto& packetData = chunk.data();
        if (packetData.transfer_id() != m_token) {
            setState(State::Failed);
            std::cerr << "Transfer ID mismatch\n";
            return;
        }
        const size_t offset = static_cast<size_t>(packetData.offset());
        const std::string& payload = packetData.payload();

        if (offset == m_current_offset) {
            m_outputStream.seekp(offset);
            m_outputStream.write(payload.data(),
                                 static_cast<std::streamsize>(payload.size()));
            if (!m_outputStream) {
                std::cerr << "Failed to write output file\n";
                setState(State::Failed);
                return;
            }
            m_current_offset += payload.size();
            std::cout << "Received: " << m_current_offset << " bytes"
                      << std::flush;
            send_ack(m_current_offset);
        } else if (offset < m_current_offset) {
            send_ack(m_current_offset);
        }
    }

    if (chunk.has_done()) {
        const auto& done = chunk.done();
        if (done.transfer_id() != m_token) {
            setState(State::Failed);
            std::cerr << "Transfer ID mismatch\n";
            return;
        }

        if (m_current_offset != done.final_size()) {
            setState(State::Failed);
            std::cerr << "Final size doesn't match\n";
            return;
        }

        m_outputStream.flush();
        m_outputStream.close();
        if (!m_outputStream) {
            std::cerr << "Failed to finish output file\n";
            setState(State::Failed);
            return;
        }

        const std::string fileHash =
            Crypto::compute_file_hash(m_output_filename);
        if (fileHash != m_transfer_data.file_hash) {
            setState(State::Failed);
            std::cerr << "File hash mismatch.\n";
            return;
        }
        send_ack(m_current_offset);
        setState(State::Closed);
        std::cout << "\nTransfer Complete!" << std::endl;
    }
}

void Client::handle_packet(const std::string& data) {
    const auto state = getState();
    if (state == State::Closed || state == State::Failed) return;

    if (state == State::WaitingHello) {
        handleHandshakePacket(data);
        return;
    }

    if (state == State::Receiving) {
        handleControlPacket(data);
    }
}

Client::State Client::getState() const {
    return m_state.load(std::memory_order_acquire);
}

void Client::setState(State state) {
    m_state.store(state, std::memory_order_release);
    m_state.notify_all();
}

void Client::waitUntilClosed() const {
    auto current = getState();
    while (current != State::Closed && current != State::Failed) {
        m_state.wait(current, std::memory_order_acquire);
        current = getState();
    }
}

void Client::start() {
    zapshare::v1::HandshakePacket handshakePacket;
    auto* hello = handshakePacket.mutable_client_hello();
    hello->set_version(zapshare::v1::PROTOCOL_VERSION_1);
    hello->set_transfer_id(m_token);
    hello->set_token(m_token);

    IdentityKeyPair receiverIdentity = generate_identity_keypair();
    m_receiverEphemeral = generate_ephemeral_keypair();
    std::string receiverNonce = random_nonce(32);
    hello->set_receiver_nonce(receiverNonce);
    auto* identity = hello->mutable_receiver_identity();
    identity->set_ephemeral_public_key(m_receiverEphemeral.public_key);
    identity->set_long_term_public_key(receiverIdentity.public_key);
    hello->set_receiver_signature(
        sign_client_hello_transcript(*hello, receiverIdentity));

    std::string bytes;
    handshakePacket.SerializeToString(&bytes);
    State expected = State::Idle;
    if (!m_state.compare_exchange_strong(expected, State::WaitingHello)) {
        return;
    }
    m_state.notify_all();
    m_sendBytes(bytes);
    std::cout << "Client ready. Waiting for Sender..." << std::endl;
}
