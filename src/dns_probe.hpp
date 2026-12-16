#ifndef GATEKEEPER_DNS_PROBE_HPP
#define GATEKEEPER_DNS_PROBE_HPP

#include <chrono>
#include <cstdint>
#include <string>

namespace gatekeeper {

// The verdict of one A query: the response code, or an unanswered probe. The
// probe exists so the service can tell a policy answer (NXDOMAIN) from an
// upstream failure (SERVFAIL); see ADR 0002.
struct DnsAnswer {
  bool answered = false;
  std::string rcode;  // NOERROR, FORMERR, SERVFAIL, NXDOMAIN, NOTIMP, REFUSED, UNKNOWN
  bool has_addresses = false;
};

// Builds the wire form of one A query for |name|: header with recursion
// desired, one question, nothing else.
std::string build_a_query(std::uint16_t id, const std::string& name);

// Parses one response message. Returns false and leaves |answer| untouched
// when the message is too short, is a query, carries another id, or cannot be
// walked record by record.
bool parse_dns_response(const std::string& wire, std::uint16_t expected_id, DnsAnswer& answer);

// Sends A queries and reports what came back. Tests substitute fakes so the
// activation logic stays verifiable without a resolver on the machine.
class ResolverProbe {
 public:
  virtual ~ResolverProbe() = default;
  virtual DnsAnswer query_a(const std::string& host, std::uint16_t port, const std::string& name,
                            bool tcp, std::chrono::milliseconds timeout) = 0;
};

// A UDP and TCP client for one A question, IPv4 addresses only. An absent UDP
// answer is reported unanswered; the caller decides about a TCP retry.
class UdpTcpProbe : public ResolverProbe {
 public:
  DnsAnswer query_a(const std::string& host, std::uint16_t port, const std::string& name, bool tcp,
                    std::chrono::milliseconds timeout) override;
};

}  // namespace gatekeeper

#endif
