#ifndef GATEKEEPER_PANEL_HTTP_HPP
#define GATEKEEPER_PANEL_HTTP_HPP

#include <cstdint>
#include <string>
#include <vector>

namespace gatekeeper {

// The panel's HTTP/1.1 subset (ADR 0007): request line, headers,
// Content-Length bodies, keep-alive off, exact-path targets. Query strings,
// fragments, chunked encoding and pipelined requests are refused as
// malformed. Every buffer is bounded; exceeding a bound is kTooLarge, not a
// crash or an unbounded allocation.
struct HttpRequest {
  std::string method;  // GET, HEAD, POST or PUT
  std::string target;  // exact path: starts with '/', no query, no fragment
  std::string body;
  std::vector<std::pair<std::string, std::string>> headers;  // names lowercased

  // The value of the named header, names compared case-insensitively; empty
  // when the header is absent.
  [[nodiscard]] std::string header(const std::string& name) const;
};

enum class HttpParseStatus : std::uint8_t { kOk, kMalformed, kTooLarge };

// Parses one complete request (head plus the announced body). The caller
// feeds whole requests only; the panel's connection state accumulates bytes
// until it holds a request. kTooLarge reports a bound that was exceeded; the
// panel answers it with 413. kMalformed is everything else, answered 400.
HttpParseStatus parse_http_request(const std::string& raw, HttpRequest& out, std::string& error);

// One rendered answer: status line, headers, body. |headers| carries the
// extras a route adds (Set-Cookie, Location) in its own order.
struct HttpResponse {
  int status = 200;
  std::string reason = "OK";
  std::string content_type;
  std::string body;
  std::vector<std::pair<std::string, std::string>> headers;
};

// Renders one response with a status line, Content-Type, Content-Length and
// Connection: close. The body is stated even for a HEAD answer; the sender
// drops it on the wire.
std::string http_response(const HttpResponse& response);

}  // namespace gatekeeper

#endif  // GATEKEEPER_PANEL_HTTP_HPP
