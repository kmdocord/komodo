#pragma once

#include "parser.hpp"

#include <algorithm>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace kmdo::kmd {
namespace fs = std::filesystem;

inline std::string normalized_path(const fs::path& path) {
  auto value = path.generic_string();
#ifdef _WIN32
  std::transform(value.begin(), value.end(), value.begin(), [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
#endif
  return value;
}

inline bool path_within(const fs::path& root, const fs::path& candidate) {
  auto root_it = root.begin();
  auto candidate_it = candidate.begin();
  for (; root_it != root.end(); ++root_it, ++candidate_it) {
    if (candidate_it == candidate.end()) return false;
#ifdef _WIN32
    std::string left = root_it->string(); std::string right = candidate_it->string();
    std::transform(left.begin(), left.end(), left.begin(), [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
    std::transform(right.begin(), right.end(), right.begin(), [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
    if (left != right) return false;
#else
    if (*root_it != *candidate_it) return false;
#endif
  }
  return true;
}

inline Value load_module(const fs::path& entry_path, const fs::path& root_path, const std::string& default_api, const std::string& default_target) {
  std::error_code error;
  const auto root = fs::canonical(root_path, error);
  if (error) throw std::runtime_error("Cannot resolve KMD API folder " + root_path.string());
  std::set<std::string> visited;
  std::set<std::string> active;

  std::function<Value(const fs::path&)> visit = [&](const fs::path& file) -> Value {
    const auto absolute = fs::canonical(file, error);
    if (error) throw std::runtime_error("Cannot read KMD module " + file.string());
    if (!path_within(root, absolute)) throw std::runtime_error("KMD module escapes its API folder " + absolute.string());
    const auto key = normalized_path(absolute);
    if (active.contains(key)) throw std::runtime_error("Circular KMD import at " + absolute.string());
    if (visited.contains(key)) throw std::runtime_error("KMD module is imported more than once " + absolute.string());
    active.insert(key);
    std::ifstream stream(absolute, std::ios::binary);
    if (!stream) throw std::runtime_error("Cannot open KMD module " + absolute.string());
    const std::string source((std::istreambuf_iterator<char>(stream)), std::istreambuf_iterator<char>());
    Value profile = parse_source(source, default_api, default_target);
    const Value imports = value_get(profile, "imports");
    std::vector<Value> children;
    for (const auto& item : imports.items) {
      if (item.kind != Value::Kind::string) throw std::runtime_error("KMD import path must be text");
      children.push_back(visit(absolute.parent_path() / fs::path(item.text)));
    }
    active.erase(key);
    visited.insert(key);
    Value matchers = Value::array();
    Value declarations = Value::array();
    Value layouts = Value::array();
    Value contexts = Value::array();
    std::set<std::string> matcher_ids;
    for (const auto& child : children) {
      if (property_text(child, "target") != property_text(profile, "target") || property_text(child, "api") != property_text(profile, "api") || property_text(child, "architecture") != property_text(profile, "architecture"))
        throw std::runtime_error("KMD imports must share target, API, and architecture with " + absolute.string());
      for (const auto& matcher : value_get(child, "matchers").items) {
        if (property_text(matcher, "api") != property_text(profile, "api")) throw std::runtime_error("Imported matcher crosses API scope " + property_text(profile, "api"));
        const auto id = property_text(matcher, "id");
        if (!matcher_ids.insert(id).second) throw std::runtime_error("Duplicate matcher id " + id + " in " + absolute.string());
        matchers.push(matcher);
      }
      for (const auto& item : value_get(child, "declarations").items) declarations.push(item);
      for (const auto& item : value_get(child, "layouts").items) layouts.push(item);
      for (const auto& item : value_get(child, "contextApis").items) {
        const auto name = item.text;
        bool seen = false; for (const auto& existing : contexts.items) if (existing.text == name) seen = true;
        if (!seen) contexts.push(item);
      }
    }
    for (const auto& matcher : value_get(profile, "matchers").items) {
      const auto id = property_text(matcher, "id");
      if (!matcher_ids.insert(id).second) throw std::runtime_error("Duplicate matcher id " + id + " in " + absolute.string());
      matchers.push(matcher);
    }
    for (const auto& item : value_get(profile, "declarations").items) declarations.push(item);
    for (const auto& item : value_get(profile, "layouts").items) layouts.push(item);
    for (const auto& item : value_get(profile, "contextApis").items) {
      bool seen = false; for (const auto& existing : contexts.items) if (existing.text == item.text) seen = true;
      if (!seen) contexts.push(item);
    }
    profile.set("imports", Value::array());
    profile.set("matchers", std::move(matchers));
    if (!declarations.items.empty()) profile.set("declarations", std::move(declarations));
    if (!layouts.items.empty()) profile.set("layouts", std::move(layouts));
    profile.set("contextApis", std::move(contexts));
    return profile;
  };

  return visit(entry_path);
}

inline Value overlay_matcher(Value profile, const std::string& matcher_id, const Value& replacement) {
  if (property_text(replacement, "id") != matcher_id) throw std::runtime_error("Overlay cannot change matcher identity: " + matcher_id);
  if (property_text(replacement, "api") != property_text(profile, "api") || property_text(replacement, "target") != property_text(profile, "target"))
    throw std::runtime_error("Overlay cannot change matcher API scope or target: " + matcher_id);
  Value matchers = Value::array();
  bool found = false;
  for (const auto& matcher : value_get(profile, "matchers").items) {
    if (property_text(matcher, "id") == matcher_id) {
      if (found) throw std::runtime_error("Overlay target is ambiguous: " + matcher_id);
      found = true;
      matchers.push(replacement);
    } else {
      matchers.push(matcher);
    }
  }
  if (!found) throw std::runtime_error("Overlay target was not found: " + matcher_id);
  profile.set("matchers", std::move(matchers));
  return profile;
}

inline Value replace_matchers(Value profile, const Value& matchers) {
  if (matchers.kind != Value::Kind::array) throw std::runtime_error("Generated matchers must be an array");
  std::set<std::string> ids;
  for (const auto& matcher : matchers.items) {
    const auto id = property_text(matcher, "id");
    if (property_text(matcher, "api") != property_text(profile, "api") || property_text(matcher, "target") != property_text(profile, "target"))
      throw std::runtime_error("Generated matcher " + id + " escapes its profile");
    if (!ids.insert(id).second) throw std::runtime_error("Generated matcher id is duplicated: " + id);
  }
  profile.set("matchers", matchers);
  return profile;
}
}  // namespace kmdo::kmd
