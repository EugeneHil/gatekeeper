#include "panel_http.hpp"

#include <gtest/gtest.h>

using gatekeeper::http_response;
using gatekeeper::HttpParseStatus;
using gatekeeper::HttpRequest;
using gatekeeper::HttpResponse;
using gatekeeper::parse_http_request;

namespace {

HttpRequest parse_ok(const std::string& raw) {
  std::string error;
  HttpRequest request;
  EXPECT_EQ(parse_http_request(raw, request, error), HttpParseStatus::kOk) << error;
  return request;
}

}  // namespace

TEST(PanelHttpTest, AMinimalGetParses) {
  const HttpRequest request = parse_ok("GET /status HTTP/1.1\r\nHost: panel\r\n\r\n");
  EXPECT_EQ(request.method, "GET");
  EXPECT_EQ(request.target, "/status");
  EXPECT_TRUE(request.body.empty());
  EXPECT_EQ(request.header("host"), "panel");
}

TEST(PanelHttpTest, HeaderNamesAreFoundCaseInsensitively) {
  const HttpRequest request = parse_ok("POST /login HTTP/1.1\r\nContent-Type: text/plain\r\n\r\n");
  EXPECT_EQ(request.header("content-type"), "text/plain");
  EXPECT_EQ(request.header("CONTENT-TYPE"), "text/plain");
  EXPECT_EQ(request.header("Content-Type"), "text/plain");
  EXPECT_EQ(request.header("cookie"), "");
}

TEST(PanelHttpTest, AContentLengthBodyParsesExactly) {
  const HttpRequest request =
      parse_ok("POST /login HTTP/1.1\r\nContent-Length: 12\r\n\r\npassword=abc");
  EXPECT_EQ(request.body, "password=abc");
  EXPECT_EQ(request.header("content-length"), "12");
}

TEST(PanelHttpTest, UnsupportedVersionsAreMalformed) {
  std::string error;
  HttpRequest request;
  EXPECT_EQ(parse_http_request("GET / HTTP/2.0\r\n\r\n", request, error),
            HttpParseStatus::kMalformed);
  EXPECT_EQ(parse_http_request("GET / HTTP/0.9\r\n\r\n", request, error),
            HttpParseStatus::kMalformed);
  EXPECT_EQ(parse_http_request("GET /\r\n\r\n", request, error), HttpParseStatus::kMalformed);
}

TEST(PanelHttpTest, QueryStringsAndFragmentsAreMalformed) {
  std::string error;
  HttpRequest request;
  EXPECT_EQ(parse_http_request("GET /status?x=1 HTTP/1.1\r\n\r\n", request, error),
            HttpParseStatus::kMalformed);
  EXPECT_EQ(parse_http_request("GET /status#frag HTTP/1.1\r\n\r\n", request, error),
            HttpParseStatus::kMalformed);
}

TEST(PanelHttpTest, ChunkedEncodingIsMalformed) {
  std::string error;
  HttpRequest request;
  EXPECT_EQ(
      parse_http_request("POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n", request, error),
      HttpParseStatus::kMalformed);
}

TEST(PanelHttpTest, AnOverlongRequestLineIsTooLarge) {
  std::string error;
  HttpRequest request;
  const std::string target(9000, 'a');
  EXPECT_EQ(parse_http_request("GET " + target + " HTTP/1.1\r\n\r\n", request, error),
            HttpParseStatus::kTooLarge);
}

TEST(PanelHttpTest, ABodyBeyondTheLimitIsTooLarge) {
  std::string error;
  HttpRequest request;
  const std::string body(300 * 1024, 'x');
  EXPECT_EQ(parse_http_request("POST /policy HTTP/1.1\r\nContent-Length: 307200\r\n\r\n" + body,
                               request, error),
            HttpParseStatus::kTooLarge);
}

TEST(PanelHttpTest, AContentLengthShorterThanTheBodyIsMalformed) {
  std::string error;
  HttpRequest request;
  EXPECT_EQ(
      parse_http_request("POST /login HTTP/1.1\r\nContent-Length: 3\r\n\r\nabcdef", request, error),
      HttpParseStatus::kMalformed);
}

TEST(PanelHttpTest, AContentLengthLongerThanTheBodyIsMalformed) {
  std::string error;
  HttpRequest request;
  EXPECT_EQ(
      parse_http_request("POST /login HTTP/1.1\r\nContent-Length: 10\r\n\r\nabc", request, error),
      HttpParseStatus::kMalformed);
}

TEST(PanelHttpTest, BytesAfterTheBodyAreMalformed) {
  std::string error;
  HttpRequest request;
  EXPECT_EQ(parse_http_request("GET / HTTP/1.1\r\n\r\nGET / HTTP/1.1\r\n\r\n", request, error),
            HttpParseStatus::kMalformed);
}

TEST(PanelHttpTest, AContentLengthBeyondUint64IsTooLarge) {
  std::string error;
  HttpRequest request;
  EXPECT_EQ(parse_http_request(
                "POST /policy HTTP/1.1\r\nContent-Length: 99999999999999999999999999\r\n\r\n",
                request, error),
            HttpParseStatus::kTooLarge);
}

TEST(PanelHttpTest, AHeaderWithoutAColonIsMalformed) {
  std::string error;
  HttpRequest request;
  EXPECT_EQ(parse_http_request("GET / HTTP/1.1\r\nBrokenHeader\r\n\r\n", request, error),
            HttpParseStatus::kMalformed);
}

TEST(PanelHttpTest, MissingMethodOrTargetIsMalformed) {
  std::string error;
  HttpRequest request;
  EXPECT_EQ(parse_http_request(" HTTP/1.1\r\n\r\n", request, error), HttpParseStatus::kMalformed);
  EXPECT_EQ(parse_http_request("GET  HTTP/1.1\r\n\r\n", request, error),
            HttpParseStatus::kMalformed);
  EXPECT_EQ(parse_http_request("notaresult HTTP/1.1\r\n\r\n", request, error),
            HttpParseStatus::kMalformed);
}

TEST(PanelHttpTest, UnknownMethodsAreMalformed) {
  std::string error;
  HttpRequest request;
  EXPECT_EQ(parse_http_request("TRACE / HTTP/1.1\r\n\r\n", request, error),
            HttpParseStatus::kMalformed);
}

TEST(PanelHttpTest, GetAndHeadWithoutABodyParse) {
  const HttpRequest get = parse_ok("GET /counters HTTP/1.1\r\n\r\n");
  EXPECT_EQ(get.method, "GET");
  const HttpRequest head = parse_ok("HEAD /status HTTP/1.1\r\n\r\n");
  EXPECT_EQ(head.method, "HEAD");
}

TEST(PanelHttpTest, ResponsesCarryStatusContentTypeAndLength) {
  HttpResponse response;
  response.status = 200;
  response.reason = "OK";
  response.content_type = "application/json";
  response.body = "{\"ok\":true}";
  const std::string rendered = http_response(response);
  EXPECT_EQ(rendered,
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
            "Content-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}");
}
