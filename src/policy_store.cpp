#include "policy_store.hpp"

#include <fstream>
#include <iterator>
#include <utility>

namespace gatekeeper {

PolicyStore::PolicyStore(std::string source_path) : source_path_(std::move(source_path)) {}

bool PolicyStore::load(std::string& error) {
  std::ifstream in(source_path_, std::ios::binary);
  if (!in) {
    error = "cannot read policy file: " + source_path_;
    last_error_ = error;
    return false;
  }
  const std::string content((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
  auto policy = Policy::from_json(content, error);
  if (policy == nullptr) {
    last_error_ = error;
    return false;
  }
  current_ = std::move(policy);
  last_error_.clear();
  error.clear();
  return true;
}

std::shared_ptr<const Policy> PolicyStore::current() const { return current_; }

const std::string& PolicyStore::last_error() const { return last_error_; }

}  // namespace gatekeeper
