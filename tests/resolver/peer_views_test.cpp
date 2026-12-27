#include "peer_views.hpp"

#include <gtest/gtest.h>

#include <chrono>
#include <filesystem>
#include <fstream>
#include <map>
#include <sstream>
#include <streambuf>
#include <string>
#include <vector>

#include "conf_template.hpp"
#include "policy.hpp"
#include "resolver_activation.hpp"

namespace fs = std::filesystem;
using gatekeeper::ActivatorOptions;
using gatekeeper::PeerLayout;
using gatekeeper::PeerPolicy;
using gatekeeper::Policy;

namespace {

std::shared_ptr<const Policy> policy_with(const std::string& domain, const std::string& action) {
  const std::string json =
      R"({"version":1,"rules":[{"domain":")" + domain + R"(","action":")" + action + R"("}]})";
  std::string error;
  auto policy = Policy::from_json(json, error);
  EXPECT_NE(policy, nullptr) << error;
  return policy;
}

PeerPolicy peer(const std::string& address, const std::string& domain, const std::string& action) {
  return {address, policy_with(domain, action)};
}

std::string read_file(const fs::path& path) {
  std::ifstream in(path, std::ios::binary);
  return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

// Every line of |text| that starts with |prefix|.
std::vector<std::string> lines_starting_with(const std::string& text, const std::string& prefix) {
  std::vector<std::string> found;
  std::istringstream in(text);
  std::string line;
  while (std::getline(in, line)) {
    if (line.rfind(prefix, 0) == 0) {
      found.push_back(line);
    }
  }
  return found;
}

const char* kTemplate =
    "# resolver config for the candidate\n"
    "server:\n"
    "  interface: {{listen}}\n"
    "exceptions: {{exceptions_zone}}\n"
    "blocks: {{blocks_zone}}\n"
    "{{peer_access}}"
    "{{peer_views}}";

class PeerViewsTest : public ::testing::Test {
 protected:
  void SetUp() override {
    dir = fs::temp_directory_path() /
          ("gatekeeper-peer-views-test-" +
           std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    std::error_code ec;
    fs::create_directories(dir / "state", ec);
    ASSERT_FALSE(ec) << ec.message();
    options.resolver_conf = (dir / "unbound.conf").string();
    options.conf_template_path = (dir / "unbound.conf.in").string();
    options.template_values = {{"listen", "127.0.0.1"}};
    options.exceptions_zone = (dir / "state" / "exceptions.rpz").string();
    options.blocks_zone = (dir / "state" / "blocks.rpz").string();
    options.candidate_dir = (dir / "candidates").string();
    write_file(dir / "unbound.conf.in", kTemplate);
  }
  void TearDown() override {
    std::error_code ec;
    fs::remove_all(dir, ec);
  }
  static void write_file(const fs::path& path, const std::string& content) {
    std::ofstream out(path, std::ios::binary);
    out << content;
  }
  // The template with |access| and |views| in the peer placeholders; the
  // multi-line fragments go in as the activator puts them, after the render.
  std::string render(const std::string& access, const std::string& views) const {
    std::map<std::string, std::string> values = options.template_values;
    values["exceptions_zone"] = "exc.rpz.candidate";
    values["blocks_zone"] = "blk.rpz.candidate";
    std::string out;
    std::string error;
    std::string text = read_file(dir / "unbound.conf.in");
    const std::string token = "peer-fragment-token";
    text.replace(text.find("{{peer_access}}"), 14, token);
    text.replace(text.find("{{peer_views}}"), 13, token + "s");
    EXPECT_TRUE(gatekeeper::render_template(text, values, out, error)) << error;
    const std::size_t at = out.find(token);
    out.replace(at, token.size() + 1, access);
    out.replace(out.find(token + "s"), token.size() + 1, views);
    return out;
  }

  fs::path dir;
  ActivatorOptions options;
};

TEST_F(PeerViewsTest, TheLayoutNamesOneZonePairPerPeerNextToTheGlobalZones) {
  std::string error;
  const PeerLayout layout = gatekeeper::peer_layout(
      {peer("10.0.0.2", "example.test", "block"), peer("10.0.0.3", "later.test", "block")}, options,
      error);

  ASSERT_TRUE(error.empty()) << error;
  ASSERT_EQ(layout.peers.size(), 2U);
  EXPECT_EQ(layout.peers[0].label, "10-0-0-2");
  EXPECT_EQ(layout.peers[0].view, "gatekeeper_peer_10-0-0-2");
  EXPECT_EQ(layout.peers[0].exceptions_zone, "10-0-0-2.exceptions.rpz.gatekeeper.test.");
  EXPECT_EQ(layout.peers[0].blocks_zone, "10-0-0-2.blocks.rpz.gatekeeper.test.");
  EXPECT_EQ(layout.peers[0].exceptions_path, (dir / "state" / "10-0-0-2.exceptions.rpz").string());
  EXPECT_EQ(layout.peers[0].blocks_path, (dir / "state" / "10-0-0-2.blocks.rpz").string());
  EXPECT_EQ(layout.peers[1].label, "10-0-0-3");
  // The fallback view covers every address no enrolled peer owns.
  EXPECT_EQ(layout.fallback.view, "gatekeeper_default");
  EXPECT_EQ(layout.fallback.exceptions_zone, "default.exceptions.rpz.gatekeeper.test.");
  EXPECT_EQ(layout.fallback.blocks_path, (dir / "state" / "default.blocks.rpz").string());
}

TEST_F(PeerViewsTest, WithoutPeersTheLayoutHasNoViewsAndRendersEmptyFragments) {
  std::string error;
  const PeerLayout layout = gatekeeper::peer_layout({}, options, error);

  ASSERT_TRUE(error.empty()) << error;
  EXPECT_TRUE(layout.peers.empty());
  EXPECT_EQ(gatekeeper::unbound_peer_access_fragment(layout), "");
  EXPECT_EQ(gatekeeper::unbound_peer_views_fragment(layout, ""), "");
}

TEST_F(PeerViewsTest, AnAddressThatIsNotAnIpv4LiteralIsRejected) {
  std::string error;
  gatekeeper::peer_layout({peer("peer.example", "example.test", "block")}, options, error);
  EXPECT_NE(error.find("peer.example"), std::string::npos) << error;

  gatekeeper::peer_layout({peer("fe80::1", "example.test", "block")}, options, error);
  EXPECT_NE(error.find("fe80::1"), std::string::npos) << error;

  gatekeeper::peer_layout({peer("10.0.0.0/24", "example.test", "block")}, options, error);
  EXPECT_NE(error.find("10.0.0.0/24"), std::string::npos) << error;
}

TEST_F(PeerViewsTest, TheSameAddressTwiceIsRejected) {
  std::string error;
  gatekeeper::peer_layout(
      {peer("10.0.0.2", "a.test", "block"), peer("10.0.0.2", "b.test", "block")}, options, error);
  EXPECT_NE(error.find("10.0.0.2"), std::string::npos) << error;
}

TEST_F(PeerViewsTest, TheFragmentsMapEachPeerAddressToItsViewAndEverythingElseToTheDefault) {
  std::string error;
  const PeerLayout layout = gatekeeper::peer_layout(
      {peer("10.0.0.2", "example.test", "block"), peer("10.0.0.3", "later.test", "block")}, options,
      error);
  ASSERT_TRUE(error.empty()) << error;

  const std::string access = gatekeeper::unbound_peer_access_fragment(layout);
  const std::vector<std::string> acl = lines_starting_with(access, "\taccess-control-view:");
  ASSERT_EQ(acl.size(), 4U) << access;
  EXPECT_EQ(acl[0], "\taccess-control-view: 10.0.0.2/32 gatekeeper_peer_10-0-0-2");
  EXPECT_EQ(acl[1], "\taccess-control-view: 10.0.0.3/32 gatekeeper_peer_10-0-0-3");
  // Every other address, IPv4 and IPv6, belongs to the default view.
  EXPECT_EQ(acl[2], "\taccess-control-view: 0.0.0.0/0 gatekeeper_default");
  EXPECT_EQ(acl[3], "\taccess-control-view: ::/0 gatekeeper_default");
  EXPECT_NE(access.find(gatekeeper::kViewsMarker), std::string::npos) << access;

  const std::string views = gatekeeper::unbound_peer_views_fragment(layout, "/cand");
  const std::vector<std::string> names = lines_starting_with(views, "\tname: \"");
  ASSERT_EQ(names.size(), 3U) << views;
  EXPECT_EQ(names[0], "\tname: \"gatekeeper_peer_10-0-0-2\"");
  EXPECT_EQ(names[1], "\tname: \"gatekeeper_peer_10-0-0-3\"");
  EXPECT_EQ(names[2], "\tname: \"gatekeeper_default\"");
  const std::vector<std::string> zones = lines_starting_with(views, "\t\tname: \"");
  ASSERT_EQ(zones.size(), 6U) << views;
  EXPECT_EQ(zones[0], "\t\tname: \"10-0-0-2.exceptions.rpz.gatekeeper.test.\"");
  EXPECT_EQ(zones[5], "\t\tname: \"default.blocks.rpz.gatekeeper.test.\"");
  const std::vector<std::string> zonefiles = lines_starting_with(views, "\t\tzonefile:");
  ASSERT_EQ(zonefiles.size(), 6U) << views;
  const auto candidate = [](const char* file) {
    return "\t\tzonefile: \"" + (fs::path("/cand") / file).string() + "\"";
  };
  EXPECT_EQ(zonefiles[0], candidate("10-0-0-2.exceptions.rpz.candidate"));
  EXPECT_EQ(zonefiles[5], candidate("default.blocks.rpz.candidate"));
  // Every zone logs nothing: no query name may reach the resolver log (ADR 0007).
  EXPECT_EQ(lines_starting_with(views, "\t\trpz-log: no").size(), 6U) << views;
  EXPECT_NE(views.find(gatekeeper::kViewsMarker), std::string::npos) << views;
}

TEST_F(PeerViewsTest, AnEmptyRpzHoldsOnlyTheSoaAndTheNsRecord) {
  const std::string zone = gatekeeper::empty_rpz_zone("default.blocks.rpz.gatekeeper.test.", 7);

  EXPECT_NE(zone.find("default.blocks.rpz.gatekeeper.test. 3600 IN SOA localhost."),
            std::string::npos)
      << zone;
  EXPECT_NE(zone.find("( 7 3600 600 86400 60 )"), std::string::npos) << zone;
  EXPECT_NE(zone.find("IN NS localhost."), std::string::npos) << zone;
  EXPECT_EQ(zone.find("CNAME"), std::string::npos) << zone;
}

TEST_F(PeerViewsTest, TheRenderedConfigCarriesViewsAfterTheServerSectionAndTheAccessInIt) {
  std::string error;
  const PeerLayout layout =
      gatekeeper::peer_layout({peer("10.0.0.2", "example.test", "block")}, options, error);
  ASSERT_TRUE(error.empty()) << error;
  write_file(options.resolver_conf, render("", ""));

  const std::string config = render(gatekeeper::unbound_peer_access_fragment(layout),
                                    gatekeeper::unbound_peer_views_fragment(layout, "/cand"));

  const std::size_t server = config.find("server:\n");
  const std::size_t access = config.find("\taccess-control-view:");
  const std::size_t view = config.find("\nview:\n");
  ASSERT_NE(server, std::string::npos);
  ASSERT_NE(access, std::string::npos);
  ASSERT_NE(view, std::string::npos);
  EXPECT_LT(server, access);
  EXPECT_LT(access, view);
  EXPECT_LT(config.find("blocks: blk.rpz.candidate"), view);
}

}  // namespace
