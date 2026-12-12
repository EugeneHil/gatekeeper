#include "dns_probe.hpp"

#include <array>
#include <atomic>
#include <chrono>
#include <cstring>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#pragma comment(lib, "ws2_32.lib")
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace gatekeeper {
namespace {

#ifdef _WIN32
using SocketFd = SOCKET;
constexpr SocketFd kInvalidFd = INVALID_SOCKET;
void close_fd(SocketFd fd) { closesocket(fd); }
#else
using SocketFd = int;
void close_fd(SocketFd fd) { close(fd); }
#endif

constexpr std::uint16_t kFlagRecursionDesired = 0x0100;
constexpr std::uint16_t kFlagResponse = 0x8000;
constexpr std::uint16_t kTypeA = 1;
constexpr std::uint16_t kRcodeCount = 6;

const char* rcode_name(std::uint16_t rcode) {
  static const std::array<const char*, kRcodeCount> kNames = {
      "NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED",
  };
  return rcode < kRcodeCount ? kNames[rcode] : "UNKNOWN";
}

void append_u16(std::string& wire, std::uint16_t value) {
  wire.push_back(static_cast<char>((static_cast<unsigned>(value) >> 8U) & 0xFFU));
  wire.push_back(static_cast<char>(static_cast<unsigned>(value) & 0xFFU));
}

std::uint16_t read_u16(const std::string& wire, std::size_t offset) {
  const auto high = static_cast<unsigned>(static_cast<unsigned char>(wire[offset]));
  const auto low = static_cast<unsigned>(static_cast<unsigned char>(wire[offset + 1]));
  return static_cast<std::uint16_t>((high << 8U) | low);
}

// The wire form of one name: length-prefixed labels and the root byte. The
// policy layer already normalized the names a probe uses.
std::string encode_qname(const std::string& name) {
  std::string wire;
  std::size_t start = 0;
  while (true) {
    const std::size_t dot = name.find('.', start);
    const std::size_t end = dot == std::string::npos ? name.size() : dot;
    if (end == start) {
      break;
    }
    wire.push_back(static_cast<char>(end - start));
    wire.append(name, start, end - start);
    if (dot == std::string::npos) {
      break;
    }
    start = dot + 1;
  }
  wire.push_back('\0');
  return wire;
}

// One name as it sits in a record: labels, possibly a compression pointer. The
// content never matters here, only its length on the wire.
bool skip_name(const std::string& wire, std::size_t& offset) {
  while (offset < wire.size()) {
    const auto length = static_cast<unsigned>(static_cast<unsigned char>(wire[offset]));
    if ((length & 0xC0U) == 0xC0U) {
      offset += 2;
      return true;
    }
    if (length == 0) {
      offset += 1;
      return true;
    }
    const std::size_t next = offset + 1 + length;
    if (next >= wire.size()) {
      return false;
    }
    offset = next;
  }
  return false;
}

bool walk_message(const std::string& wire, std::uint16_t expected_id, DnsAnswer& answer) {
  if (wire.size() < 12 || read_u16(wire, 0) != expected_id) {
    return false;
  }
  const auto flags = static_cast<unsigned>(read_u16(wire, 2));
  if ((flags & static_cast<unsigned>(kFlagResponse)) == 0) {
    return false;
  }
  answer.rcode = rcode_name(static_cast<std::uint16_t>(flags & 0x000FU));
  answer.answered = true;
  answer.has_addresses = false;

  std::size_t offset = 12;
  for (int question = read_u16(wire, 4); question > 0; --question) {
    if (!skip_name(wire, offset) || offset + 4 > wire.size()) {
      return false;
    }
    offset += 4;
  }
  const std::size_t answer_count = read_u16(wire, 6);
  for (std::size_t record = 0; record < answer_count; ++record) {
    if (!skip_name(wire, offset) || offset + 10 > wire.size()) {
      return false;
    }
    const std::uint16_t type = read_u16(wire, offset);
    const std::uint16_t length = read_u16(wire, offset + 8);
    offset += 10;
    if (offset + length > wire.size()) {
      return false;
    }
    if (type == kTypeA && length == 4) {
      answer.has_addresses = true;
    }
    offset += length;
  }
  return true;
}

std::uint16_t next_id() {
  static std::atomic<std::uint16_t> counter{0};
  const auto ticks = std::chrono::steady_clock::now().time_since_epoch().count();
  const auto spread = static_cast<unsigned>(ticks) & 0xFFFFU;
  return static_cast<std::uint16_t>(counter.fetch_add(1) + spread);
}

void startup_sockets() {
#ifdef _WIN32
  static const bool ready = [] {
    WSADATA data;
    return WSAStartup(MAKEWORD(2, 2), &data) == 0;
  }();
  (void)ready;
#endif
}

void set_socket_timeout(SocketFd fd, std::chrono::milliseconds timeout) {
#ifdef _WIN32
  const DWORD milliseconds = static_cast<DWORD>(timeout.count());
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&milliseconds),
             sizeof(milliseconds));
#else
  timeval limit;
  limit.tv_sec = static_cast<decltype(limit.tv_sec)>(timeout.count() / 1000);
  limit.tv_usec = static_cast<decltype(limit.tv_usec)>((timeout.count() % 1000) * 1000);
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof(limit));
#endif
}

// The loopback of one wait: receive until the deadline passes, keeping only
// messages that parse to this query's id.
DnsAnswer receive_answer(SocketFd fd, std::uint16_t id,
                         std::chrono::steady_clock::time_point deadline, bool tcp) {
  std::string received;
  while (std::chrono::steady_clock::now() < deadline) {
    if (tcp) {
      std::array<char, 2> prefix{};
      const int header = static_cast<int>(recv(fd, prefix.data(), 2, 0));
      if (header <= 0) {
        return {};
      }
      const std::size_t length =
          (static_cast<unsigned>(static_cast<unsigned char>(prefix[0])) << 8U) |
          static_cast<unsigned>(static_cast<unsigned char>(prefix[1]));
      received.assign(length, '\0');
      std::size_t filled = 0;
      while (filled < length) {
        const int bytes = static_cast<int>(
            recv(fd, received.data() + filled, static_cast<int>(length - filled), 0));
        if (bytes <= 0) {
          return {};
        }
        filled += static_cast<std::size_t>(bytes);
      }
    } else {
      std::array<char, 4096> buffer{};
      const int bytes = static_cast<int>(
          recvfrom(fd, buffer.data(), static_cast<int>(buffer.size()), 0, nullptr, nullptr));
      if (bytes <= 0) {
        return {};
      }
      received.assign(buffer.data(), static_cast<std::size_t>(bytes));
    }
    DnsAnswer answer;
    if (parse_dns_response(received, id, answer)) {
      return answer;
    }
    // Another id or a stray datagram: keep waiting until the deadline.
  }
  return {};
}

}  // namespace

std::string build_a_query(std::uint16_t id, const std::string& name) {
  std::string wire;
  append_u16(wire, id);
  append_u16(wire, kFlagRecursionDesired);
  append_u16(wire, 1);  // one question
  append_u16(wire, 0);
  append_u16(wire, 0);
  append_u16(wire, 0);
  wire += encode_qname(name);
  append_u16(wire, kTypeA);
  append_u16(wire, 1);  // IN
  return wire;
}

bool parse_dns_response(const std::string& wire, std::uint16_t expected_id, DnsAnswer& answer) {
  DnsAnswer parsed;
  if (!walk_message(wire, expected_id, parsed)) {
    return false;
  }
  answer = std::move(parsed);
  return true;
}

DnsAnswer UdpTcpProbe::query_a(const std::string& host, std::uint16_t port, const std::string& name,
                               bool tcp, std::chrono::milliseconds timeout) {
  DnsAnswer result;
  if (name.empty() || port == 0) {
    return result;
  }
  const std::uint16_t id = next_id();
  const std::string wire = build_a_query(id, name);

  startup_sockets();
  const SocketFd fd =
      socket(AF_INET, tcp ? SOCK_STREAM : SOCK_DGRAM, tcp ? IPPROTO_TCP : IPPROTO_UDP);
  if (fd == static_cast<SocketFd>(-1)) {
    return result;
  }
  sockaddr_in address;
  std::memset(&address, 0, sizeof(address));
  address.sin_family = AF_INET;
  address.sin_port = htons(port);
  if (inet_pton(AF_INET, host.c_str(), &address.sin_addr) != 1) {
    close_fd(fd);
    return result;
  }
  set_socket_timeout(fd, timeout);

  const auto deadline = std::chrono::steady_clock::now() + timeout;
  if (tcp) {
    if (connect(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == 0) {
      std::string framed;
      append_u16(framed, static_cast<std::uint16_t>(wire.size()));
      framed += wire;
      if (send(fd, framed.data(), static_cast<int>(framed.size()), 0) ==
          static_cast<int>(framed.size())) {
        result = receive_answer(fd, id, deadline, true);
      }
    }
  } else {
    const auto sent = sendto(fd, wire.data(), static_cast<int>(wire.size()), 0,
                             reinterpret_cast<sockaddr*>(&address), sizeof(address));
    if (sent == static_cast<int>(wire.size())) {
      result = receive_answer(fd, id, deadline, false);
    }
  }
  close_fd(fd);
  return result;
}

}  // namespace gatekeeper
