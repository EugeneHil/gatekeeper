#include "dns_probe.hpp"

#include <gtest/gtest.h>

#include <chrono>
#include <string>
#include <thread>

using gatekeeper::build_a_query;
using gatekeeper::DnsAnswer;
using gatekeeper::parse_dns_response;
using gatekeeper::UdpTcpProbe;

namespace {

std::string bytes(std::initializer_list<int> values) {
  std::string out;
  for (int value : values) {
    out.push_back(static_cast<char>(value));
  }
  return out;
}

std::string name_labels(const std::string& dotted) {
  std::string wire;
  std::size_t start = 0;
  while (true) {
    const std::size_t dot = dotted.find('.', start);
    const std::string label =
        dotted.substr(start, dot == std::string::npos ? std::string::npos : dot - start);
    if (label.empty()) {
      break;
    }
    wire.push_back(static_cast<char>(label.size()));
    wire += label;
    if (dot == std::string::npos) {
      break;
    }
    start = dot + 1;
  }
  wire.push_back('\0');
  return wire;
}

// Header with one question for name and |answers| answer records to follow.
// flags_high defaults to 0x81: response, recursion desired, recursion available.
std::string question_only(std::uint16_t id, int flags_low, const std::string& name, int answers = 0,
                          int flags_high = 0x81) {
  return bytes({static_cast<int>(id >> 8), static_cast<int>(id & 0xFF), flags_high, flags_low, 0x00,
                0x01, 0x00, static_cast<int>(answers), 0x00, 0x00, 0x00, 0x00}) +
         name_labels(name) + bytes({0x00, 0x01, 0x00, 0x01});
}

}  // namespace

TEST(DnsWireTest, BuildsTheAQueryTheLabSends) {
  const std::string wire = build_a_query(0x1234, "www.example.test");
  const std::string expected =
      bytes({0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}) +
      name_labels("www.example.test") + bytes({0x00, 0x01, 0x00, 0x01});
  EXPECT_EQ(wire, expected);
}

TEST(DnsWireTest, ParsesANoerrorAnswerWithAnAddressBehindACompressionPointer) {
  std::string wire = question_only(0x1234, 0x80, "example.test", 1);
  wire +=
      bytes({0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 192, 0, 2, 1});
  DnsAnswer answer;
  ASSERT_TRUE(parse_dns_response(wire, 0x1234, answer));
  EXPECT_EQ(answer.rcode, "NOERROR");
  EXPECT_TRUE(answer.has_addresses);
}

TEST(DnsWireTest, ParsesAPolicyNxdomainWithoutRecords) {
  const std::string wire = question_only(0x1234, 0x83, "example.test");
  DnsAnswer answer;
  ASSERT_TRUE(parse_dns_response(wire, 0x1234, answer));
  EXPECT_EQ(answer.rcode, "NXDOMAIN");
  EXPECT_FALSE(answer.has_addresses);
}

TEST(DnsWireTest, ParsesAnUpstreamServfail) {
  const std::string wire = question_only(0x1234, 0x82, "example.test");
  DnsAnswer answer;
  ASSERT_TRUE(parse_dns_response(wire, 0x1234, answer));
  EXPECT_EQ(answer.rcode, "SERVFAIL");
}

TEST(DnsWireTest, ReadsTheRcodeOfEveryDefinedResponseCode) {
  const std::pair<int, const char*> codes[] = {{0, "NOERROR"},  {1, "FORMERR"}, {2, "SERVFAIL"},
                                               {3, "NXDOMAIN"}, {4, "NOTIMP"},  {5, "REFUSED"}};
  for (const auto& code : codes) {
    DnsAnswer answer;
    ASSERT_TRUE(parse_dns_response(question_only(0x1234, 0x80 | code.first, "example.test"), 0x1234,
                                   answer));
    EXPECT_EQ(answer.rcode, code.second);
  }
}

TEST(DnsWireTest, RefusesATruncatedResponse) {
  DnsAnswer answer;
  EXPECT_FALSE(parse_dns_response("\x12\x34\x81", 0x1234, answer));
}

TEST(DnsWireTest, RefusesAResponseWithAnotherId) {
  DnsAnswer answer;
  EXPECT_FALSE(parse_dns_response(question_only(0x4321, 0x83, "example.test"), 0x1234, answer));
}

TEST(DnsWireTest, RefusesSomethingThatIsNotAResponse) {
  // A query has the response bit clear; an answer must have it set.
  DnsAnswer answer;
  EXPECT_FALSE(
      parse_dns_response(question_only(0x1234, 0x00, "example.test", 0, 0x01), 0x1234, answer));
}

TEST(DnsWireTest, SkipsRecordsInTheAnswerSectionWithoutUnderstandingThem) {
  std::string wire = question_only(0x1234, 0x80, "example.test", 2);
  // A CNAME record followed by the A record for its target: the probe only
  // needs to walk both and spot the A record.
  const std::string target = name_labels("target.example.test");
  wire += bytes({0xC0, 0x0C, 0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C}) +
          bytes({0x00, static_cast<int>(target.size())}) + target;
  wire +=
      bytes({0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 192, 0, 2, 1});
  DnsAnswer answer;
  ASSERT_TRUE(parse_dns_response(wire, 0x1234, answer));
  EXPECT_EQ(answer.rcode, "NOERROR");
  EXPECT_TRUE(answer.has_addresses);
}
