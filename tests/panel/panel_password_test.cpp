#include "panel_password.hpp"

#include <gtest/gtest.h>

#include "store.hpp"

using gatekeeper::hash_operator_password;
using gatekeeper::OperatorCredential;
using gatekeeper::random_bytes;
using gatekeeper::verify_operator_password;

TEST(PanelPasswordTest, TheRightPasswordVerifiesAndTheWrongOneDoesNot) {
  std::string error;
  OperatorCredential credential;
  ASSERT_TRUE(hash_operator_password("correct horse battery staple", 2000, credential, error))
      << error;
  EXPECT_EQ(credential.salt.size(), 16U);
  EXPECT_EQ(credential.hash.size(), 32U);
  EXPECT_EQ(credential.iterations, 2000);
  EXPECT_TRUE(verify_operator_password("correct horse battery staple", credential, error)) << error;
  EXPECT_FALSE(verify_operator_password("incorrect horse battery staple", credential, error));
}

TEST(PanelPasswordTest, EveryHashCarriesItsOwnSalt) {
  std::string error;
  OperatorCredential first;
  OperatorCredential second;
  ASSERT_TRUE(hash_operator_password("same password", 2000, first, error)) << error;
  ASSERT_TRUE(hash_operator_password("same password", 2000, second, error)) << error;
  EXPECT_NE(first.salt, second.salt);
  EXPECT_NE(first.hash, second.hash);
  EXPECT_TRUE(verify_operator_password("same password", second, error));
}

TEST(PanelPasswordTest, AHashThatDoesNotMatchTheRecordIsRejected) {
  std::string error;
  OperatorCredential credential;
  ASSERT_TRUE(hash_operator_password("the password", 2000, credential, error)) << error;
  OperatorCredential tampered = credential;
  tampered.hash[0] = static_cast<char>(tampered.hash[0] ^ 0x01);
  EXPECT_FALSE(verify_operator_password("the password", tampered, error));
}

TEST(PanelPasswordTest, BrokenInputShapesAreErrorsNotRejections) {
  std::string error;
  OperatorCredential credential;
  ASSERT_TRUE(hash_operator_password("x", 2000, credential, error)) << error;

  error.clear();
  OperatorCredential no_salt = credential;
  no_salt.salt.clear();
  EXPECT_FALSE(verify_operator_password("x", no_salt, error));
  EXPECT_NE(error.find("salt"), std::string::npos) << error;

  error.clear();
  OperatorCredential no_hash = credential;
  no_hash.hash.clear();
  EXPECT_FALSE(verify_operator_password("x", no_hash, error));
  EXPECT_NE(error.find("shape"), std::string::npos) << error;

  error.clear();
  OperatorCredential no_iterations = credential;
  no_iterations.iterations = 0;
  EXPECT_FALSE(verify_operator_password("x", no_iterations, error));
  EXPECT_NE(error.find("iteration"), std::string::npos) << error;

  error.clear();
  OperatorCredential short_hash = credential;
  short_hash.hash.resize(16);
  EXPECT_FALSE(verify_operator_password("x", short_hash, error));
  EXPECT_NE(error.find("shape"), std::string::npos) << error;
}

TEST(PanelPasswordTest, TheRandomSourceYieldsDifferentBytesOfTheAskedLength) {
  std::string error;
  std::string first;
  std::string second;
  ASSERT_TRUE(random_bytes(32, first, error)) << error;
  ASSERT_TRUE(random_bytes(32, second, error)) << error;
  EXPECT_EQ(first.size(), 32U);
  EXPECT_EQ(second.size(), 32U);
  EXPECT_NE(first, second);
}
