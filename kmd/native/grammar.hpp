#pragma once

#include <tao/pegtl.hpp>

#include <string>
#include <vector>

namespace kmdo::kmd {
namespace pegtl = tao::pegtl;

namespace grammar {
struct identifier_start : pegtl::sor<pegtl::alpha, pegtl::one<'_', '$'>> {};
struct identifier_char : pegtl::sor<pegtl::alnum, pegtl::one<'_', '$'>> {};
struct identifier : pegtl::seq<identifier_start, pegtl::star<identifier_char>> {};
struct type_keyword : pegtl::seq<pegtl::string<"type">, pegtl::not_at<identifier_char>> {};
struct extern_keyword : pegtl::seq<pegtl::string<"extern">, pegtl::not_at<identifier_char>> {};
struct ws : pegtl::star<pegtl::space> {};
struct spaces : pegtl::plus<pegtl::space> {};
struct block_comment : pegtl::seq<pegtl::one<'('>, pegtl::one<'*'>, pegtl::until<pegtl::seq<pegtl::one<'*'>, pegtl::one<')'>>>> {};
struct line_comment : pegtl::seq<pegtl::one<'/'>, pegtl::one<'/'>, pegtl::until<pegtl::eolf>> {};
struct annotation : pegtl::seq<pegtl::one<'['>, pegtl::one<'@'>, pegtl::until<pegtl::one<']'>>> {};
struct repr : pegtl::seq<annotation, ws, type_keyword> {};
struct record : pegtl::seq<repr, ws, identifier, ws, pegtl::one<'='>, ws, pegtl::one<'{' >, pegtl::until<pegtl::one<'}'>>> {};
struct opaque : pegtl::seq<type_keyword, ws, identifier> {};
struct attributes : pegtl::seq<pegtl::one<'['>, pegtl::one<'@'>, pegtl::until<pegtl::one<']'>>> {};
struct extern_decl : pegtl::seq<attributes, ws, extern_keyword, ws, identifier, ws, pegtl::one<':'>, pegtl::until<pegtl::eolf>> {};
struct quoted_string : pegtl::seq<pegtl::one<'"'>, pegtl::until<pegtl::one<'"'>>> {};
struct import_keyword : pegtl::seq<pegtl::string<"import">, pegtl::not_at<identifier_char>> {};
struct context_keyword : pegtl::seq<pegtl::string<"context">, pegtl::not_at<identifier_char>> {};
struct architecture_keyword : pegtl::seq<pegtl::string<"architecture">, pegtl::not_at<identifier_char>> {};
struct image_keyword : pegtl::seq<pegtl::string<"image">, pegtl::not_at<identifier_char>> {};
struct import_directive : pegtl::seq<import_keyword, spaces, quoted_string> {};
struct context_directive : pegtl::seq<context_keyword, spaces, pegtl::sor<quoted_string, identifier>> {};
struct architecture_directive : pegtl::seq<architecture_keyword, spaces, identifier> {};
struct image_directive : pegtl::seq<image_keyword, spaces, quoted_string> {};
struct declaration : pegtl::sor<record, extern_decl, opaque> {};
struct document : pegtl::seq<pegtl::star<pegtl::sor<spaces, block_comment, line_comment, import_directive, context_directive, architecture_directive, image_directive, declaration>>, pegtl::eof> {};
}  // namespace grammar

struct Captures {
  std::vector<std::string> records;
  std::vector<std::string> opaques;
  std::vector<std::string> externs;
  std::vector<std::string> imports;
  std::vector<std::string> contexts;
  std::vector<std::string> architectures;
  std::vector<std::string> images;
};

template <typename Rule>
struct action : pegtl::nothing<Rule> {};

template <>
struct action<grammar::record> {
  template <typename Input>
  static void apply(const Input& input, Captures& out) { out.records.push_back(input.string()); }
};

template <>
struct action<grammar::opaque> {
  template <typename Input>
  static void apply(const Input& input, Captures& out) { out.opaques.push_back(input.string()); }
};

template <>
struct action<grammar::extern_decl> {
  template <typename Input>
  static void apply(const Input& input, Captures& out) { out.externs.push_back(input.string()); }
};
template <>
struct action<grammar::import_directive> {
  template <typename Input>
  static void apply(const Input& input, Captures& out) { out.imports.push_back(input.string()); }
};
template <>
struct action<grammar::context_directive> {
  template <typename Input>
  static void apply(const Input& input, Captures& out) { out.contexts.push_back(input.string()); }
};
template <>
struct action<grammar::architecture_directive> {
  template <typename Input>
  static void apply(const Input& input, Captures& out) { out.architectures.push_back(input.string()); }
};
template <>
struct action<grammar::image_directive> {
  template <typename Input>
  static void apply(const Input& input, Captures& out) { out.images.push_back(input.string()); }
};
}  // namespace kmdo::kmd
