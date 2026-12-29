#pragma once

#include "value.hpp"
#include <tao/pegtl.hpp>

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <vector>

namespace kmdo::kmd {
struct Token {
  enum class Kind { word, string, number, symbol } kind;
  std::string value;
  size_t line;
};

namespace query_grammar {
namespace pegtl = tao::pegtl;
struct escaped_char : pegtl::seq<pegtl::one<'\\'>, pegtl::any> {};
struct quoted : pegtl::seq<pegtl::one<'"'>, pegtl::star<pegtl::sor<escaped_char, pegtl::not_one<'"', '\\'>>>, pegtl::one<'"'>> {};
struct hex_number : pegtl::seq<pegtl::one<'0'>, pegtl::one<'x', 'X'>, pegtl::plus<pegtl::xdigit>> {};
struct decimal_number : pegtl::plus<pegtl::digit> {};
struct identifier_start : pegtl::sor<pegtl::alpha, pegtl::one<'_', '$'>> {};
struct identifier_char : pegtl::sor<pegtl::alnum, pegtl::one<'_', '$', '.', '-'>> {};
struct identifier : pegtl::seq<identifier_start, pegtl::star<identifier_char>> {};
struct symbol : pegtl::one<'{', '}', '(', ')', ':', ',', '[', ']' > {};
struct line_comment : pegtl::sor<pegtl::seq<pegtl::one<'#'>, pegtl::until<pegtl::eolf>>, pegtl::seq<pegtl::string<"//">, pegtl::until<pegtl::eolf>>> {};
struct token : pegtl::sor<quoted, hex_number, decimal_number, identifier, symbol> {};
struct document : pegtl::seq<pegtl::star<pegtl::sor<pegtl::space, line_comment, token>>, pegtl::eof> {};
}  // namespace query_grammar

struct QueryTokens { std::vector<Token> values; };
template <typename Rule> struct query_action : tao::pegtl::nothing<Rule> {};
template <typename Input> inline size_t token_line(const Input& input) { return input.current_position().line; }
template <> struct query_action<query_grammar::quoted> {
  template <typename Input> static void apply(const Input& input, QueryTokens& out) {
    const std::string raw = input.string();
    std::string decoded;
    for (size_t index = 1; index + 1 < raw.size(); ++index) {
      if (raw[index] == '\\' && index + 2 < raw.size()) {
        const char escaped = raw[++index];
        switch (escaped) { case 'n': decoded.push_back('\n'); break; case 'r': decoded.push_back('\r'); break; case 't': decoded.push_back('\t'); break; case '"': decoded.push_back('"'); break; case '\\': decoded.push_back('\\'); break; default: throw std::runtime_error("Unsupported escape in KMD string"); }
      } else decoded.push_back(raw[index]);
    }
    out.values.push_back({Token::Kind::string, std::move(decoded), token_line(input)});
  }
};
template <> struct query_action<query_grammar::hex_number> { template <typename Input> static void apply(const Input& in, QueryTokens& out) { out.values.push_back({Token::Kind::number, in.string(), token_line(in)}); } };
template <> struct query_action<query_grammar::decimal_number> { template <typename Input> static void apply(const Input& in, QueryTokens& out) { out.values.push_back({Token::Kind::number, in.string(), token_line(in)}); } };
template <> struct query_action<query_grammar::identifier> { template <typename Input> static void apply(const Input& in, QueryTokens& out) { out.values.push_back({Token::Kind::word, in.string(), token_line(in)}); } };
template <> struct query_action<query_grammar::symbol> { template <typename Input> static void apply(const Input& in, QueryTokens& out) { out.values.push_back({Token::Kind::symbol, in.string(), token_line(in)}); } };

inline bool space(char value) { return value == ' ' || value == '\t' || value == '\r' || value == '\n'; }
inline bool digit(char value) { return value >= '0' && value <= '9'; }
inline bool hex(char value) { return digit(value) || (value >= 'a' && value <= 'f') || (value >= 'A' && value <= 'F'); }
inline bool word_start(char value) { return (value >= 'a' && value <= 'z') || (value >= 'A' && value <= 'Z') || value == '_' || value == '$'; }
inline bool word_part(char value) { return word_start(value) || digit(value) || value == '.' || value == '-'; }
inline bool api_name(const std::string& value) {
  if (value.empty() || !word_start(value.front())) return false;
  for (size_t index = 1; index < value.size(); ++index)
    if (!(word_start(value[index]) || digit(value[index]) || value[index] == '-')) return false;
  return true;
}

inline std::vector<Token> tokenize_query(const std::string& source) {
  QueryTokens out;
  tao::pegtl::text_view_input input(source);
  tao::pegtl::parse<query_grammar::document, query_action>(input, out);
  return std::move(out.values);
}

class QueryParser {
 public:
  QueryParser(std::vector<Token> tokens, std::string default_api, std::string default_target)
      : tokens_(std::move(tokens)), default_api_(std::move(default_api)), default_target_(std::move(default_target)) {}

  Value parse() {
    Value matchers = Value::array();
    Value imports = Value::array();
    Value contexts = Value::array();
    std::string target, api, image;
    std::string architecture = "x86_64";
    bool has_profile = false;
    while (cursor_ < tokens_.size()) {
      if (peek("image")) { take(); image = string_scalar(); if (image.find('/') != std::string::npos || image.find('\\') != std::string::npos) fail("KMD image must be a file name"); continue; }
      if (peek("architecture")) { take(); architecture = string_scalar(); if (architecture != "x86_64" && architecture != "aarch64") fail("Unsupported matcher architecture " + architecture); continue; }
      if (peek("import")) { take(); const auto path = take(); if (path.kind != Token::Kind::string || path.value.size() < 4 || path.value.substr(path.value.size() - 4) != ".kmd") fail("KMD import needs a .kmd path"); imports.push(Value::string(path.value)); continue; }
      if (peek("context")) { take(); const auto context = scalar(); if (context.kind != Value::Kind::string || !api_name(context.text)) fail("Matcher context must name one API folder"); contexts.push(context); continue; }
      if (peek("profile")) {
        has_profile = true;
        take(); const auto profile_api = string_scalar(); require("target"); const auto profile_target = string_scalar();
        if (!api.empty() && api != profile_api) fail("KMD file mixes API scopes");
        if (!target.empty() && target != profile_target) fail("KMD file mixes Phoenix targets");
        api = profile_api; target = profile_target; continue;
      }
      require("rule");
      has_profile = true;
      Value matcher = rule();
      const auto matcher_api = property_string(matcher, "api");
      const auto matcher_target = property_string(matcher, "target");
      if (!api.empty() && api != matcher_api) fail("KMD file mixes API scopes");
      if (!target.empty() && target != matcher_target) fail("KMD file mixes Phoenix targets");
      api = matcher_api; target = matcher_target; matchers.push(std::move(matcher));
    }
    if (!has_profile) fail("KMD file has no profile or rules");
    if (target.empty()) target = default_target_;
    if (api.empty()) api = default_api_;
    if (target != "discord-phoenix-rust-gpui") fail("Unsupported Phoenix target " + target);
    Value unique_contexts = Value::array();
    std::vector<std::string> seen;
    for (const auto& context : contexts.items) if (std::find(seen.begin(), seen.end(), context.text) == seen.end()) { seen.push_back(context.text); unique_contexts.push(context); }
    Value out = object({{"format", Value::string("komodo-phoenix-matchers")}, {"version", Value::number_value(1)}, {"architecture", Value::string(architecture)}, {"target", Value::string(target)}, {"api", Value::string(api)}, {"imports", std::move(imports)}, {"contextApis", std::move(unique_contexts)}, {"matchers", std::move(matchers)}});
    if (!image.empty()) out.set("image", Value::string(image));
    return out;
  }

 private:
  std::vector<Token> tokens_;
  size_t cursor_ = 0;
  std::string default_api_;
  std::string default_target_;

  [[noreturn]] void fail(const std::string& message) const {
    const size_t line = cursor_ < tokens_.size() ? tokens_[cursor_].line : (tokens_.empty() ? 1 : tokens_.back().line);
    throw std::runtime_error(message + " on line " + std::to_string(line));
  }
  bool peek(const std::string& value) const { return cursor_ < tokens_.size() && tokens_[cursor_].value == value; }
  Token take() { if (cursor_ >= tokens_.size()) fail("Unexpected end of KMD"); return tokens_[cursor_++]; }
  void require(const std::string& value) { if (!peek(value)) fail("Expected " + value); ++cursor_; }
  std::string string_scalar() { const auto value = scalar(); if (value.kind != Value::Kind::string) fail("Expected string"); return value.text; }
  Value scalar() {
    const auto token = take();
    if (token.kind == Token::Kind::string || token.kind == Token::Kind::word) return Value::string(token.value);
    if (token.kind == Token::Kind::number) {
      try { return Value::number_value(std::stod(token.value, nullptr)); }
      catch (...) { fail("Invalid KMD number"); }
    }
    fail("Expected a KMD scalar");
  }
  Value arguments() {
    Value out = Value::object();
    if (!peek("(")) return out;
    take();
    while (!peek(")")) {
      const auto key = take();
      if (peek(":")) { take(); out.set(key.value, scalar()); }
      else {
        if (!out.keys.empty()) fail("Expected named matcher argument");
        out.set("value", key.kind == Token::Kind::number ? Value::number_value(std::stod(key.value, nullptr)) : Value::string(key.value));
      }
      if (!peek(")")) require(",");
    }
    take(); return out;
  }
  Value fields() {
    Value out = Value::object();
    require("{");
    while (!peek("}")) {
      const auto key = take().value;
      if (key == "fingerprint" || key == "abi") { out.set(key, fields()); continue; }
      if (peek("[")) {
        take(); Value values = Value::array();
        while (!peek("]")) { values.push(scalar()); if (!peek("]")) require(","); }
        take(); out.set(key, std::move(values));
      } else out.set(key, scalar());
    }
    take(); return out;
  }
  Value rule() {
    const std::string id = string_scalar();
    require("{");
    Value values = Value::object();
    Value uses = Value::array();
    Value variants = Value::object();
    Value hook;
    bool has_hook = false;
    while (!peek("}")) {
      const std::string key = take().value;
      if (key == "uses") {
        require("{");
        while (!peek("}")) uses.push(object({{"name", Value::string(take().value)}, {"args", arguments()}}));
        take(); continue;
      }
      if (key == "hook") {
        const std::string selector = take().value;
        const Value args = arguments(); const Value props = fields();
        const std::string mode = optional_string(props, "mode", "detour");
        const std::string preset = optional_string(props, "preset", "native_default");
        if (mode != "detour" && mode != "call") fail("Unknown hook mode " + mode);
        if (preset != "native_default" && preset != "sysv64_default" && preset != "win64_default") fail("Unknown hook ABI preset " + preset);
        hook = object({{"selector", Value::string(selector)}, {"args", args}, {"mode", Value::string(mode)}, {"preset", Value::string(preset)}}); has_hook = true; continue;
      }
      if (key == "variant") { variant(variants); continue; }
      if (key == "abi" || key == "fingerprint") {
        const Value props = fields();
        for (size_t property_index = 0; property_index < props.keys.size(); ++property_index) {
          const auto& name = props.keys[property_index];
          const auto& value = props.values[property_index];
          if (key == "fingerprint" && value.kind != Value::Kind::string) fail("Fingerprint values must be strings");
          if (key == "abi" && value.kind == Value::Kind::array) {
            std::string joined;
            for (const auto& item : value.items) { if (!joined.empty()) joined += name == "registers" ? "\n" : ","; joined += item.text; }
            values.set("abi." + name, Value::string(joined));
          } else values.set(key + "." + name, value);
        }
        continue;
      }
      values.set(key, scalar());
    }
    take();
    const std::string target = required_string(values, "target", id);
    const std::string api = required_string(values, "api", id);
    const std::string label = required_string(values, "finding", id);
    const std::string section = optional_string(values, "section", ".text");
    const std::string bytes = optional_string(values, "fingerprint.bytes", "");
    const auto pairs = split_bytes(bytes);
    std::string pattern, mask;
    for (const auto& byte : pairs) {
      if (byte != "??" && !hex_byte(byte)) fail("Rule " + id + " fingerprint bytes must be hex pairs or ??");
      pattern += byte == "??" ? "00" : byte;
      mask += byte == "??" ? "00" : "ff";
    }
    const std::string abi_kind = optional_string(values, "abi.kind", has_hook ? property_string(hook, "mode") : "detour");
    const std::string convention = optional_string(values, "abi.convention", has_hook ? preset_convention(property_string(hook, "preset")) : "auto");
    Value abi = object({{"kind", Value::string(abi_kind == "call" ? "call" : "detour")}, {"convention", Value::string(convention)}});
    const std::string registers = optional_string(values, "abi.registers", "");
    if (!registers.empty()) { Value list = Value::array(); size_t start = 0; while (start <= registers.size()) { const auto end = registers.find('\n', start); list.push(Value::string(registers.substr(start, end == std::string::npos ? std::string::npos : end - start))); if (end == std::string::npos) break; start = end + 1; } abi.set("registers", std::move(list)); }
    const std::string select = optional_string(values, "select", "unique");
    const std::string callable = optional_string(values, "abi.callable", "false");
    if (callable != "true" && callable != "false") fail("Rule abi.callable must be true or false");
    if (callable == "true") {
      if (optional_string(values, "abi.entry", "false") != "true") fail("Callable ABI needs abi.entry true");
      const std::string supported[] = {"bool", "i32", "u32", "i64", "u64", "pointer"};
      const std::string arguments = optional_string(values, "abi.arguments", "");
      Value argument_types = Value::array();
      if (!arguments.empty()) {
        size_t start = 0;
        while (start <= arguments.size()) {
          const auto end = arguments.find(',', start);
          const auto argument = arguments.substr(start, end == std::string::npos ? std::string::npos : end - start);
          if (argument_types.items.size() >= 6 || std::find(std::begin(supported), std::end(supported), argument) == std::end(supported)) fail("Callable ABI accepts at most six supported argument types");
          argument_types.push(Value::string(argument));
          if (end == std::string::npos) break;
          start = end + 1;
        }
      }
      const std::string returns = optional_string(values, "abi.returns", "void");
      if (returns != "void" && std::find(std::begin(supported), std::end(supported), returns) == std::end(supported)) fail("Unsupported callable return type");
      abi.set("callable", Value::boolean_value(true)); abi.set("entry", Value::boolean_value(true));
      abi.set("arguments", std::move(argument_types)); abi.set("returns", Value::string(returns));
    }
    if (select != "unique" && select != "all") fail("Rule select must be unique or all");
    if (select == "all" && has_hook) fail("Cannot hook every finding");
    Value out = object({{"id", Value::string(id)}, {"target", Value::string(target)}, {"api", Value::string(api)}, {"label", Value::string(label)}, {"section", Value::string(section)}, {"status", Value::string(!pairs.empty() || !uses.items.empty() || has(values, "symbol") ? "ready" : "unresolved")}, {"select", Value::string(select)}, {"uses", std::move(uses)}});
    if (!pairs.empty()) { out.set("pattern", Value::string(pattern)); out.set("mask", Value::string(mask)); }
    if (has(values, "symbol")) out.set("symbol", get(values, "symbol"));
    for (const auto* key : {"addend", "minimum_bytes"}) if (has(values, key)) out.set(key == std::string("minimum_bytes") ? "minimumBytes" : key, get(values, key));
    if (!pairs.empty() || has(values, "symbol") || !uses.items.empty()) out.set("abi", std::move(abi));
    if (!variants.keys.empty()) out.set("variants", std::move(variants));
    if (has_hook) out.set("hook", std::move(hook));
    return out;
  }
  void variant(Value& variants) {
    const std::string format = string_scalar();
    if (format != "ELF64" && format != "PE32+" && format != "Mach-O64") fail("Unknown executable format " + format);
    const Value props = fields(); const Value fingerprint = get(props, "fingerprint");
    if (fingerprint.kind != Value::Kind::object || !has(fingerprint, "bytes")) fail("Variant needs fingerprint bytes");
    const auto pairs = split_bytes(property_string(fingerprint, "bytes"));
    std::string pattern, mask;
    for (const auto& byte : pairs) { if (byte != "??" && !hex_byte(byte)) fail("Variant fingerprint must use hex pairs or ??"); pattern += byte == "??" ? "00" : byte; mask += byte == "??" ? "00" : "ff"; }
    Value abi_fields = get(props, "abi");
    const std::string convention = optional_string(abi_fields, "convention", "sysv64");
    const std::string kind = optional_string(abi_fields, "kind", "detour");
    Value variant = object({{"pattern", Value::string(pattern)}, {"mask", Value::string(mask)}, {"abi", object({{"kind", Value::string(kind == "call" ? "call" : "detour")}, {"convention", Value::string(convention)}})}});
    for (const auto& [source, dest] : {std::pair{"section", "section"}, {"addend", "addend"}, {"minimum_bytes", "minimumBytes"}}) if (has(props, source)) variant.set(dest, get(props, source));
    variants.set(format, std::move(variant));
  }
  static bool has(const Value& value, const std::string& key) { return std::find(value.keys.begin(), value.keys.end(), key) != value.keys.end(); }
  static Value get(const Value& value, const std::string& key) { for (size_t index = 0; index < value.keys.size(); ++index) if (value.keys[index] == key) return value.values[index]; return {}; }
  static std::string property_string(const Value& value, const std::string& key) { const auto item = get(value, key); return item.kind == Value::Kind::string ? item.text : ""; }
  static std::string optional_string(const Value& value, const std::string& key, const std::string& fallback) { return has(value, key) ? property_string(value, key) : fallback; }
  std::string required_string(const Value& value, const std::string& key, const std::string& id) { if (!has(value, key) || property_string(value, key).empty()) fail("Rule " + id + " needs " + key); return property_string(value, key); }
  static std::string preset_convention(const std::string& preset) { return preset == "win64_default" ? "win64" : (preset == "native_default" ? "auto" : "sysv64"); }
  static std::vector<std::string> split_bytes(const std::string& source) { std::vector<std::string> out; size_t cursor = 0; while (cursor < source.size()) { while (cursor < source.size() && space(source[cursor])) ++cursor; if (cursor == source.size()) break; const size_t start = cursor; while (cursor < source.size() && !space(source[cursor])) ++cursor; out.push_back(source.substr(start, cursor - start)); } return out; }
  static bool hex_byte(const std::string& value) { return value.size() == 2 && hex(value[0]) && hex(value[1]); }
};

inline Value parse_query(const std::string& source, const std::string& api, const std::string& target) {
  return QueryParser(tokenize_query(source), api, target).parse();
}
}  // namespace kmdo::kmd
