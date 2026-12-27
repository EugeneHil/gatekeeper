#include "panel_http.hpp"

#include <charconv>
#include <cstdint>

namespace gatekeeper {
namespace {

// The bounds of the subset. A request that needs more is not a request the
// panel wants to hold in memory.
constexpr std::size_t kMaxRequestLine = 8192;
constexpr std::size_t kMaxHeaderLine = 16384;
constexpr std::size_t kMaxHeaderCount = 100;
constexpr std::size_t kMaxBody = 262144;

[[nodiscard]] bool is_allowed_method(const std::string& method) {
  return method == "GET" || method == "HEAD" || method == "POST" || method == "PUT";
}

[[nodiscard]] bool is_allowed_version(const std::string& version) {
  return version == "HTTP/1.0" || version == "HTTP/1.1";
}

// Lowercases an ASCII string; header names are compared case-insensitively.
[[nodiscard]] std::string ascii_lower(const std::string& text) {
  std::string lowered = text;
  for (char& c : lowered) {
    if (c >= 'A' && c <= 'Z') {
      c = static_cast<char>(c - 'A' + 'a');
    }
  }
  return lowered;
}

[[nodiscard]] std::string trim(const std::string& text) {
  const auto first = text.find_first_not_of(" \t");
  if (first == std::string::npos) {
    return {};
  }
  const auto last = text.find_last_not_of(" \t");
  return text.substr(first, last - first + 1);
}

// Parses "METHOD SP TARGET SP VERSION" into the request. False on a line the
// subset does not speak, with |error| saying why.
bool parse_request_line(const std::string& line, HttpRequest& out, std::string& error) {
  const std::size_t first_space = line.find(' ');
  const std::size_t second_space = line.rfind(' ');
  if (first_space == std::string::npos || second_space == first_space) {
    error = "the request line is not METHOD SP TARGET SP VERSION";
    return false;
  }
  out.method = line.substr(0, first_space);
  out.target = line.substr(first_space + 1, second_space - first_space - 1);
  const std::string version = line.substr(second_space + 1);
  if (!is_allowed_method(out.method)) {
    error = "the method is not one of GET, HEAD, POST, PUT";
    return false;
  }
  if (out.target.empty() || out.target[0] != '/' || out.target.find('?') != std::string::npos ||
      out.target.find('#') != std::string::npos || out.target.find(' ') != std::string::npos) {
    error = "the target is not an exact path";
    return false;
  }
  if (!is_allowed_version(version)) {
    error = "only HTTP/1.0 and HTTP/1.1 are spoken";
    return false;
  }
  return true;
}

// The content length a request announces, when it announces one.
struct ContentLength {
  bool seen = false;
  std::size_t bytes = 0;
};

// Reads one "NAME: VALUE" line into the request's headers and the announced
// content length into |content_length|. kMalformed on a line the subset does
// not accept; kTooLarge when a bound was exceeded.
HttpParseStatus parse_header_line(const std::string& line, HttpRequest& out,
                                  ContentLength& content_length, std::string& error) {
  const std::size_t colon = line.find(':');
  if (colon == std::string::npos || colon == 0) {
    error = "a header line is not NAME: VALUE";
    return HttpParseStatus::kMalformed;
  }
  const std::string name = ascii_lower(trim(line.substr(0, colon)));
  const std::string value = trim(line.substr(colon + 1));
  if (name.empty() || name.find(' ') != std::string::npos) {
    error = "a header name is not a token";
    return HttpParseStatus::kMalformed;
  }
  if (name == "transfer-encoding") {
    // No chunked support: bodies arrive with an exact Content-Length.
    error = "transfer encoding is not part of the subset";
    return HttpParseStatus::kMalformed;
  }
  if (name == "content-length") {
    // More digits than uint64 can hold is already beyond any bound.
    if (value.size() > 18) {
      error = "the body exceeds the limit";
      return HttpParseStatus::kTooLarge;
    }
    const char* begin = value.data();
    const char* end_ptr = begin + value.size();
    std::uint64_t parsed = 0;
    const auto result = std::from_chars(begin, end_ptr, parsed, 10);
    if (result.ec != std::errc() || result.ptr != end_ptr) {
      error = "the content length is not a decimal number";
      return HttpParseStatus::kMalformed;
    }
    if (parsed > kMaxBody) {
      error = "the body exceeds the limit";
      return HttpParseStatus::kTooLarge;
    }
    content_length.bytes = static_cast<std::size_t>(parsed);
    content_length.seen = true;
  }
  out.headers.emplace_back(name, value);
  return HttpParseStatus::kOk;
}

}  // namespace

std::string HttpRequest::header(const std::string& name) const {
  const std::string wanted = ascii_lower(name);
  for (const auto& [stored_name, value] : headers) {
    if (stored_name == wanted) {
      return value;
    }
  }
  return {};
}

HttpParseStatus parse_http_request(const std::string& raw, HttpRequest& out, std::string& error) {
  error.clear();
  out = HttpRequest{};

  // The head ends with the first empty line. Without it there is no complete
  // request to parse.
  const std::size_t head_end = raw.find("\r\n\r\n");
  if (head_end == std::string::npos) {
    error = "the request head is not terminated";
    return HttpParseStatus::kMalformed;
  }

  const std::string head = raw.substr(0, head_end + 2);  // keeps the head's final CRLF
  const std::size_t body_start = head_end + 4;

  const std::size_t line_end = head.find("\r\n");
  const std::string request_line = head.substr(0, line_end);
  if (request_line.size() > kMaxRequestLine) {
    error = "the request line exceeds the limit";
    return HttpParseStatus::kTooLarge;
  }
  if (!parse_request_line(request_line, out, error)) {
    return HttpParseStatus::kMalformed;
  }

  // The header lines between the request line and the empty line.
  ContentLength content_length;
  std::size_t position = line_end + 2;
  while (position < head.size()) {
    const std::size_t end = head.find("\r\n", position);
    if (end == std::string::npos) {
      error = "a header line is not terminated";
      return HttpParseStatus::kMalformed;
    }
    const std::string line = head.substr(position, end - position);
    position = end + 2;
    if (line.empty()) {
      break;  // the head's final CRLF already ended the head
    }
    if (line.size() > kMaxHeaderLine) {
      error = "a header line exceeds the limit";
      return HttpParseStatus::kTooLarge;
    }
    if (out.headers.size() >= kMaxHeaderCount) {
      error = "the request carries more headers than the subset accepts";
      return HttpParseStatus::kMalformed;
    }
    const HttpParseStatus status = parse_header_line(line, out, content_length, error);
    if (status != HttpParseStatus::kOk) {
      return status;
    }
  }

  // The body: exactly the announced bytes, nothing more.
  if (!content_length.seen) {
    if (raw.size() != body_start) {
      error = "the request carries a body without a content length";
      return HttpParseStatus::kMalformed;
    }
    return HttpParseStatus::kOk;
  }
  const std::size_t body_end = body_start + content_length.bytes;
  if (raw.size() != body_end) {
    error = raw.size() < body_end ? "the body is shorter than the content length"
                                  : "the request carries bytes after the body";
    return HttpParseStatus::kMalformed;
  }
  out.body = raw.substr(body_start, content_length.bytes);
  return HttpParseStatus::kOk;
}

std::string http_response(const HttpResponse& response) {
  std::string rendered;
  rendered.reserve(response.body.size() + 128);
  rendered += "HTTP/1.1 ";
  rendered += std::to_string(response.status);
  rendered += ' ';
  rendered += response.reason;
  rendered += "\r\n";
  for (const auto& [name, value] : response.headers) {
    rendered += name;
    rendered += ": ";
    rendered += value;
    rendered += "\r\n";
  }
  rendered += "Content-Type: ";
  rendered += response.content_type;
  rendered += "\r\nContent-Length: ";
  rendered += std::to_string(response.body.size());
  rendered += "\r\n";
  rendered += "Connection: close\r\n";
  rendered += "\r\n";
  rendered += response.body;
  return rendered;
}

}  // namespace gatekeeper
