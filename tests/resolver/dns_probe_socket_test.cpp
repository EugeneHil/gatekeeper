#include <gtest/gtest.h>

#include <chrono>
#include <string>
#include <thread>

#include "dns_probe.hpp"

// Loopback servers that answer one canned response, so the probe's socket layer
// runs against real transports on every platform the tests build on.

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#pragma comment(lib, "ws2_32.lib")
using SocketHandle = SOCKET;
constexpr SocketHandle kInvalidSocket = INVALID_SOCKET;
#else
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
using SocketHandle = int;
constexpr SocketHandle kInvalidSocket = -1;
#endif

namespace {

using gatekeeper::DnsAnswer;
using gatekeeper::UdpTcpProbe;

#ifdef _WIN32
using SignedSize = int;
#else
using SignedSize = ssize_t;
#endif

void startup_sockets() {
#ifdef _WIN32
  static const bool ready = [] {
    WSADATA data;
    return WSAStartup(MAKEWORD(2, 2), &data) == 0;
  }();
  (void)ready;
#endif
}

void close_socket(SocketHandle fd) {
#ifdef _WIN32
  closesocket(fd);
#else
  close(fd);
#endif
}

// Binds a listening UDP socket on 127.0.0.1.
SocketHandle open_udp(std::uint16_t& port) {
  startup_sockets();
  const SocketHandle fd = socket(AF_INET, SOCK_DGRAM, 0);
  if (fd == kInvalidSocket) {
    return kInvalidSocket;
  }
  sockaddr_in address;
  address.sin_family = AF_INET;
  address.sin_port = 0;
  address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  if (bind(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0) {
    close_socket(fd);
    return kInvalidSocket;
  }
  socklen_t length = sizeof(address);
  getsockname(fd, reinterpret_cast<sockaddr*>(&address), &length);
  port = ntohs(address.sin_port);
  return fd;
}

// Binds a listening TCP socket on 127.0.0.1 and starts accepting.
SocketHandle open_tcp(std::uint16_t& port) {
  startup_sockets();
#ifdef _WIN32
  const SocketHandle fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
#else
  const SocketHandle fd = socket(AF_INET, SOCK_STREAM, 0);
#endif
  if (fd == kInvalidSocket) {
    return kInvalidSocket;
  }
  sockaddr_in address;
  address.sin_family = AF_INET;
  address.sin_port = 0;
  address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  if (bind(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0) {
    close_socket(fd);
    return kInvalidSocket;
  }
  if (listen(fd, 4) != 0) {
    close_socket(fd);
    return kInvalidSocket;
  }
  socklen_t length = sizeof(address);
  getsockname(fd, reinterpret_cast<sockaddr*>(&address), &length);
  port = ntohs(address.sin_port);
  return fd;
}

// A well-formed NXDOMAIN response carrying the id of the query it answers.
std::string nxdomain_response(const char* query_id) {
  std::string wire;
  wire.push_back(static_cast<char>(static_cast<unsigned char>(query_id[0])));
  wire.push_back(static_cast<char>(static_cast<unsigned char>(query_id[1])));
  static const int kFlags[] = {0x81, 0x83, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
  for (int byte : kFlags) {
    wire.push_back(static_cast<char>(byte));
  }
  return wire;
}

// Answers every UDP datagram with an NXDOMAIN response that carries the
// query's id, sent back to the source, until the socket closes.
void serve_udp(SocketHandle fd) {
  char buffer[4096];
  sockaddr_in source;
  socklen_t length = sizeof(source);
  while (true) {
    const SignedSize received =
        recvfrom(fd, buffer, sizeof(buffer), 0, reinterpret_cast<sockaddr*>(&source), &length);
    if (received <= 0) {
      break;
    }
    const std::string response = nxdomain_response(buffer);
    sendto(fd, response.data(), static_cast<int>(response.size()), 0,
           reinterpret_cast<sockaddr*>(&source), sizeof(source));
  }
}

// Answers one TCP connection per query with an NXDOMAIN response carrying the
// query's id, length prefixed as DNS over TCP requires.
void serve_tcp(SocketHandle fd) {
  while (true) {
    const SocketHandle client = accept(fd, nullptr, nullptr);
    if (client == kInvalidSocket) {
      break;
    }
    // Two bytes of length prefix, then the message whose first two bytes are
    // the id the response has to carry.
    char header[2];
    int filled = 0;
    while (filled < 2) {
      const int bytes = recv(client, header + filled, 2 - filled, 0);
      if (bytes <= 0) {
        break;
      }
      filled += bytes;
    }
    const int length = filled == 2 ? (static_cast<unsigned char>(header[0]) << 8) |
                                         static_cast<unsigned char>(header[1])
                                   : 0;
    char query[4096];
    int message = 0;
    while (message < length) {
      const int bytes = recv(client, query + message, length - message, 0);
      if (bytes <= 0) {
        break;
      }
      message += bytes;
    }
    if (message == length && length >= 2) {
      const std::string response = nxdomain_response(query);
      const std::uint16_t size = static_cast<std::uint16_t>(response.size());
      const char prefix[2] = {static_cast<char>((size >> 8) & 0xFF),
                              static_cast<char>(size & 0xFF)};
      send(client, prefix, 2, 0);
      send(client, response.data(), static_cast<int>(response.size()), 0);
    }
    close_socket(client);
  }
}

}  // namespace

TEST(DnsProbeSocketTest, AsksOverUdpAndReadsTheResponseCode) {
  std::uint16_t port = 0;
  const SocketHandle server = open_udp(port);
  ASSERT_NE(server, kInvalidSocket);
  std::thread serve(serve_udp, server);
  UdpTcpProbe probe;
  const DnsAnswer answer =
      probe.query_a("127.0.0.1", port, "example.test", false, std::chrono::seconds(3));
  close_socket(server);
  serve.join();
  ASSERT_TRUE(answer.answered);
  EXPECT_EQ(answer.rcode, "NXDOMAIN");
}

TEST(DnsProbeSocketTest, AsksOverTcpWithTheLengthPrefixAndReadsTheResponseCode) {
  std::uint16_t port = 0;
  const SocketHandle server = open_tcp(port);
  ASSERT_NE(server, kInvalidSocket);
  std::thread serve(serve_tcp, server);
  UdpTcpProbe probe;
  const DnsAnswer answer =
      probe.query_a("127.0.0.1", port, "example.test", true, std::chrono::seconds(3));
  close_socket(server);
  serve.join();
  ASSERT_TRUE(answer.answered);
  EXPECT_EQ(answer.rcode, "NXDOMAIN");
}

TEST(DnsProbeSocketTest, ReportsSilenceWhenNothingAnswersInTime) {
  std::uint16_t port = 0;
  const SocketHandle server = open_udp(port);
  ASSERT_NE(server, kInvalidSocket);
  // The socket stays bound but nothing serves it, like a dead resolver port.
  UdpTcpProbe probe;
  const DnsAnswer answer =
      probe.query_a("127.0.0.1", port, "example.test", false, std::chrono::milliseconds(600));
  close_socket(server);
  EXPECT_FALSE(answer.answered);
  EXPECT_TRUE(answer.rcode.empty());
}
