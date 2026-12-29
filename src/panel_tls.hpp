#ifndef GATEKEEPER_PANEL_TLS_HPP
#define GATEKEEPER_PANEL_TLS_HPP

#include <openssl/ssl.h>

#include <memory>
#include <string>

namespace gatekeeper {

// The panel's TLS material (ADR 0007, accepted 2026-12-27): a self-signed
// certificate generated at first run with the OpenSSL API - 2048-bit RSA, CN
// gatekeeper.panel, ten years - kept next to the database, outside Git. A
// restart loads the existing pair instead of regenerating it.
class PanelTlsContext {
 public:
  PanelTlsContext() = default;
  PanelTlsContext(const PanelTlsContext&) = delete;
  PanelTlsContext& operator=(const PanelTlsContext&) = delete;

  // Loads the pair from |state_dir|, or generates it when either file is
  // missing, and builds the server SSL_CTX. False with |error| when the
  // material cannot be produced; the context stays null then.
  bool prepare(const std::string& state_dir, std::string& error);

  [[nodiscard]] SSL_CTX* server_context() const { return server_context_.get(); }
  [[nodiscard]] const std::string& certificate_path() const { return certificate_path_; }
  [[nodiscard]] const std::string& key_path() const { return key_path_; }

 private:
  // Generates the self-signed pair into |certificate_path| and |key_path|.
  bool generate_pair(std::string& error);
  // Loads the existing pair into a fresh server context.
  bool load_pair(std::string& error);
  // Builds the server context and loads the material into it.
  bool build_server_context(std::string& error);

  struct SslCtxDeleter {
    void operator()(SSL_CTX* context) const { SSL_CTX_free(context); }
  };

  std::unique_ptr<SSL_CTX, SslCtxDeleter> server_context_;
  std::string state_dir_;
  std::string certificate_path_;
  std::string key_path_;
};

}  // namespace gatekeeper

#endif  // GATEKEEPER_PANEL_TLS_HPP
