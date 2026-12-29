#pragma once

#include "grammar.hpp"
#include "value.hpp"

#include <charconv>
#include <algorithm>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace kmdo::kmd {
inline bool ml_space(char value) { return value == ' ' || value == '\t' || value == '\r' || value == '\n'; }
inline bool ml_hex(char value) { return (value >= '0' && value <= '9') || (value >= 'a' && value <= 'f') || (value >= 'A' && value <= 'F'); }
inline std::string trim_text(std::string value) {
  const auto first = value.find_first_not_of(" \t\r\n");
  if (first == std::string::npos) return {};
  return value.substr(first, value.find_last_not_of(" \t\r\n") - first + 1);
}

inline std::string quoted_attribute(const std::string& source, const std::string& name) {
  const auto found = source.find(name);
  if (found == std::string::npos) return {};
  const auto begin = source.find('"', found + name.size());
  if (begin == std::string::npos) return {};
  const auto end = source.find('"', begin + 1);
  if (end == std::string::npos) return {};
  return source.substr(begin + 1, end - begin - 1);
}
inline std::string directive_value(const std::string& source, const std::string& keyword) {
  const auto begin = source.find(keyword);
  if (begin == std::string::npos) return {};
  const auto value_start = source.find_first_not_of(" \t", begin + keyword.size());
  if (value_start == std::string::npos) return {};
  if (source[value_start] == '"') {
    const auto end = source.find('"', value_start + 1);
    return end == std::string::npos ? std::string{} : source.substr(value_start + 1, end - value_start - 1);
  }
  const auto end = source.find_first_of(" \t\r\n", value_start);
  return source.substr(value_start, end == std::string::npos ? std::string::npos : end - value_start);
}

inline std::vector<std::string> split_type_fields(const std::string& source) {
  std::vector<std::string> parts;
  size_t start = 0;
  int depth = 0;
  for (size_t index = 0; index < source.size(); ++index) {
    if (source[index] == '(' || source[index] == '<') ++depth;
    else if (source[index] == ')' || source[index] == '>') --depth;
    else if (source[index] == ',' && depth == 0) { parts.push_back(trim_text(source.substr(start, index - start))); start = index + 1; }
    if (depth < 0) throw std::runtime_error("Unbalanced KMD type expression");
  }
  if (depth != 0) throw std::runtime_error("Unbalanced KMD type expression");
  const auto tail = trim_text(source.substr(start));
  if (!tail.empty()) parts.push_back(tail);
  return parts;
}

struct TypeLayout { size_t size; size_t align; };
inline size_t align_to(size_t value, size_t alignment) { return (value + alignment - 1) / alignment * alignment; }
inline bool has_property(const Value& value, const std::string& key) { return std::find(value.keys.begin(), value.keys.end(), key) != value.keys.end(); }
inline std::string property_text(const Value& value, const std::string& key) { const auto field = value_get(value, key); return field.kind == Value::Kind::string ? field.text : std::string{}; }
inline std::pair<std::string, std::vector<std::string>> generic_type(const std::string& raw) {
  const auto type = trim_text(raw);
  if (type.size() > 7 && type.substr(type.size() - 7) == " option") return {"option", {trim_text(type.substr(0, type.size() - 7))}};
  const auto open = type.find('(');
  if (open == std::string::npos || type.back() != ')') return {};
  const auto name = trim_text(type.substr(0, open));
  const auto args = split_type_fields(type.substr(open + 1, type.size() - open - 2));
  return {name, args};
}

inline Value parse_type_ast(const std::string& raw) {
  const auto type = trim_text(raw);
  if (type.rfind("*const ", 0) == 0)
    return object({{"kind", Value::string("pointer")}, {"mutable", Value::boolean_value(false)}, {"inner", parse_type_ast(type.substr(7))}});
  if (type.rfind("*mut ", 0) == 0)
    return object({{"kind", Value::string("pointer")}, {"mutable", Value::boolean_value(true)}, {"inner", parse_type_ast(type.substr(5))}});
  const auto generic = generic_type(type);
  if (generic.first == "option" && generic.second.size() == 1)
    return object({{"kind", Value::string("option")}, {"inner", parse_type_ast(generic.second[0])}});
  if (generic.first == "result" && generic.second.size() == 2) {
    Value args = Value::array(); args.push(parse_type_ast(generic.second[0])); args.push(parse_type_ast(generic.second[1]));
    return object({{"kind", Value::string("result")}, {"args", std::move(args)}});
  }
  static const std::vector<std::string> primitives = {"unit", "bool", "u8", "i8", "u16", "i16", "u32", "i32", "u64", "i64", "usize", "isize", "f32", "f64"};
  const bool primitive = std::find(primitives.begin(), primitives.end(), type) != primitives.end();
  if (type.empty()) throw std::runtime_error("KMD type cannot be empty");
  return object({{"kind", Value::string(primitive ? "primitive" : "named")}, {"name", Value::string(type)}});
}

inline Value parse_signature_ast(const std::string& signature) {
  int depth = 0;
  size_t arrow = std::string::npos;
  for (size_t index = 0; index + 1 < signature.size(); ++index) {
    if (signature[index] == '(') ++depth;
    else if (signature[index] == ')') --depth;
    else if (signature[index] == '-' && signature[index + 1] == '>' && depth == 0) { arrow = index; break; }
  }
  if (arrow == std::string::npos) throw std::runtime_error("Invalid KMD extern signature " + signature);
  const auto arguments = trim_text(signature.substr(0, arrow));
  Value args = Value::array();
  if (arguments != "unit") {
    if (arguments.size() < 2 || arguments.front() != '(' || arguments.back() != ')') throw std::runtime_error("KMD extern arguments must be parenthesized");
    const auto body = trim_text(arguments.substr(1, arguments.size() - 2));
    if (!body.empty()) for (const auto& argument : split_type_fields(body)) args.push(parse_type_ast(argument));
  }
  return object({{"args", std::move(args)}, {"result", parse_type_ast(signature.substr(arrow + 2))}});
}

inline Value layout_records(const Value& declarations, size_t pointer_size = 8) {
  const std::vector<std::pair<std::string, size_t>> scalars = {{"bool", 1}, {"u8", 1}, {"i8", 1}, {"u16", 2}, {"i16", 2}, {"u32", 4}, {"i32", 4}, {"f32", 4}, {"u64", 8}, {"i64", 8}, {"f64", 8}, {"usize", pointer_size}, {"isize", pointer_size}};
  std::vector<std::string> opaque_names;
  std::vector<Value> records;
  for (const auto& item : declarations.items) {
    if (property_text(item, "kind") == "opaque") opaque_names.push_back(property_text(item, "name"));
    if (property_text(item, "kind") == "record") records.push_back(item);
  }
  std::vector<std::string> active;
  std::vector<std::pair<std::string, Value>> done;
  std::function<Value(const std::string&)> layout_record;
  std::function<TypeLayout(const std::string&, const std::string&, const std::string&)> layout_type;
  layout_type = [&](const std::string& type_name, const std::string& owner, const std::string& field_name) -> TypeLayout {
    for (const auto& scalar : scalars) if (scalar.first == type_name) return {scalar.second, std::min(scalar.second, pointer_size)};
    if (std::find(opaque_names.begin(), opaque_names.end(), type_name) != opaque_names.end()) return {pointer_size, pointer_size};
    if (type_name.rfind("*const ", 0) == 0 || type_name.rfind("*mut ", 0) == 0) return {pointer_size, pointer_size};
    const auto generic = generic_type(type_name);
    if (generic.first == "option" && generic.second.size() == 1) {
      const auto inner = layout_type(generic.second[0], owner, field_name);
      const size_t value_offset = align_to(1, inner.align);
      return {align_to(value_offset + inner.size, inner.align), inner.align};
    }
    if (generic.first == "result" && generic.second.size() == 2) {
      const auto left = layout_type(generic.second[0], owner, field_name);
      const auto right = layout_type(generic.second[1], owner, field_name);
      const size_t union_align = std::max(left.align, right.align);
      const size_t union_size = align_to(std::max(left.size, right.size), union_align);
      return {align_to(align_to(1, union_align) + union_size, union_align), union_align};
    }
    for (const auto& candidate : records) if (property_text(candidate, "name") == type_name) {
      const auto nested = layout_record(type_name);
      return {static_cast<size_t>(value_get(nested, "size").number), static_cast<size_t>(value_get(nested, "align").number)};
    }
    throw std::runtime_error("No layout rule for " + owner + "." + field_name + " type " + type_name);
  };
  layout_record = [&](const std::string& name) -> Value {
    for (const auto& item : done) if (item.first == name) return item.second;
    if (std::find(active.begin(), active.end(), name) != active.end()) throw std::runtime_error("Recursive by-value KMD record " + name);
    const Value* record = nullptr;
    for (const auto& item : records) if (property_text(item, "name") == name) { record = &item; break; }
    if (!record) throw std::runtime_error("Unknown KMD record " + name);
    active.push_back(name);
    const Value fields = value_get(*record, "fields");
    Value field_layouts = Value::array();
    size_t offset = 0, max_align = 1;
    for (const auto& field : fields.items) {
      const auto field_name = property_text(field, "name");
      const auto type_name = property_text(field, "type");
      const TypeLayout type = layout_type(type_name, name, field_name);
      offset = align_to(offset, type.align);
      field_layouts.push(object({{"name", Value::string(field_name)}, {"offset", Value::number_value(static_cast<double>(offset))}, {"size", Value::number_value(static_cast<double>(type.size))}, {"align", Value::number_value(static_cast<double>(type.align))}}));
      offset += type.size; max_align = std::max(max_align, type.align);
    }
    active.pop_back();
    const std::string repr = property_text(*record, "repr");
    Value result = object({{"name", Value::string(name)}, {"repr", Value::string(repr)}, {"stable", Value::boolean_value(repr == "c")}, {"size", Value::number_value(static_cast<double>(align_to(offset, max_align)))}, {"align", Value::number_value(static_cast<double>(max_align))}, {"fields", std::move(field_layouts)}});
    done.emplace_back(name, result);
    return result;
  };
  Value out = Value::array();
  for (const auto& record : records) out.push(layout_record(property_text(record, "name")));
  return out;
}

inline Value parse_ml(const std::string& source, const std::string& api, const std::string& target) {
  Captures captures;
  pegtl::text_view_input input(source);
  pegtl::parse<grammar::document, action>(input, captures);
  Value declarations = Value::array();
  Value matchers = Value::array();
  Value imports = Value::array();
  Value contexts = Value::array();
  std::string architecture = "x86_64";
  std::string image;
  for (const auto& raw : captures.imports) {
    const auto imported = directive_value(raw, "import");
    if (imported.empty() || imported.size() < 4 || imported.substr(imported.size() - 4) != ".kmd") throw std::runtime_error("KMD import needs a .kmd path");
    imports.push(Value::string(imported));
  }
  for (const auto& raw : captures.contexts) {
    const auto context = directive_value(raw, "context");
    if (context.empty()) throw std::runtime_error("KMD context needs an API name");
    contexts.push(Value::string(context));
  }
  for (const auto& raw : captures.architectures) {
    architecture = directive_value(raw, "architecture");
    if (architecture != "x86_64" && architecture != "aarch64") throw std::runtime_error("Unsupported KMD architecture " + architecture);
  }
  for (const auto& raw : captures.images) {
    image = directive_value(raw, "image");
    if (image.find('/') != std::string::npos || image.find('\\') != std::string::npos) throw std::runtime_error("KMD image must be a file name");
  }
  for (const auto& raw : captures.opaques) {
    const auto name_at = raw.find("type") + 4;
    declarations.push(object({{"kind", Value::string("opaque")}, {"name", Value::string(trim_text(raw.substr(name_at)))}}));
  }
  for (const auto& raw : captures.records) {
    const auto brace = raw.find('{'); const auto equal = raw.find('=');
    const auto header = trim_text(raw.substr(0, equal));
    const auto split = header.find_last_of(" \t\r\n");
    const auto name = trim_text(header.substr(split == std::string::npos ? 0 : split + 1));
    const auto repr = raw.find("repr(c)") != std::string::npos ? "c" : "rust";
    const auto close = raw.find('}', brace);
    if (brace == std::string::npos || close == std::string::npos || equal == std::string::npos) throw std::runtime_error("Invalid KMD record " + name);
    Value fields = Value::array();
    const auto body = raw.substr(brace + 1, close - brace - 1);
    for (const auto& part : split_type_fields(body)) {
      const auto colon = part.find(':');
      if (colon == std::string::npos) throw std::runtime_error("Record field needs a type in " + name);
      const auto field_type = trim_text(part.substr(colon + 1));
      fields.push(object({{"name", Value::string(trim_text(part.substr(0, colon)))}, {"type", Value::string(field_type)}, {"typeAst", parse_type_ast(field_type)}}));
    }
    declarations.push(object({{"kind", Value::string("record")}, {"name", Value::string(name)}, {"repr", Value::string(repr)}, {"fields", std::move(fields)}}));
  }
  for (const auto& raw : captures.externs) {
    const auto extern_at = raw.find("extern"); const auto colon = raw.find(':', extern_at);
    if (extern_at == std::string::npos || colon == std::string::npos) throw std::runtime_error("Invalid KMD extern declaration");
    const auto name = trim_text(raw.substr(extern_at + 6, colon - extern_at - 6));
    const auto abi = quoted_attribute(raw, "abi");
    const auto symbol = quoted_attribute(raw, "symbol");
    if ((abi != "c" && abi != "rust") || symbol.empty()) throw std::runtime_error("Extern " + name + " needs abi and symbol attributes");
    const auto signature = trim_text(raw.substr(colon + 1));
    if (signature.empty()) throw std::runtime_error("Extern " + name + " needs a signature");
    const auto signature_ast = parse_signature_ast(signature);
    Value declaration = object({{"kind", Value::string("extern")}, {"name", Value::string(name)}, {"abi", Value::string(abi)}, {"symbol", Value::string(symbol)}, {"signature", Value::string(signature)}, {"args", value_get(signature_ast, "args")}, {"resultType", value_get(signature_ast, "result")}});
    const auto fingerprint = quoted_attribute(raw, "fingerprint");
    if (!fingerprint.empty()) declaration.set("fingerprint", Value::string(fingerprint));
    const auto offset_at = raw.find("offset");
    if (offset_at != std::string::npos) {
      const auto equals = raw.find('=', offset_at);
      if (equals != std::string::npos) {
        const auto number = trim_text(raw.substr(equals + 1));
        try { declaration.set("offset", Value::number_value(static_cast<double>(std::stoull(number, nullptr, 0)))); }
        catch (...) { throw std::runtime_error("Extern " + name + " has an invalid fingerprint offset"); }
      }
    }
    declarations.push(declaration);
    const auto exact = !fingerprint.empty() && fingerprint.find("...") == std::string::npos;
    std::string pattern, mask;
    if (exact) {
      size_t cursor = 0;
      while (cursor < fingerprint.size()) {
        while (cursor < fingerprint.size() && ml_space(fingerprint[cursor])) ++cursor;
        if (cursor == fingerprint.size()) break;
        const size_t begin = cursor;
        while (cursor < fingerprint.size() && !ml_space(fingerprint[cursor])) ++cursor;
        const auto byte = fingerprint.substr(begin, cursor - begin);
        const auto valid = byte.size() == 2 && ml_hex(byte[0]) && ml_hex(byte[1]);
        const auto wildcard = byte == "??";
        if (!valid && !wildcard) throw std::runtime_error("Extern " + name + " fingerprint has an invalid byte");
        pattern += wildcard ? "00" : byte;
        mask += wildcard ? "00" : "ff";
      }
    }
    std::string id = name;
    std::replace(id.begin(), id.end(), '_', '.');
    Value matcher = object({{"id", Value::string(id)}, {"target", Value::string(target)}, {"api", Value::string(api)}, {"label", Value::string(name)}, {"section", Value::string(".text")}, {"symbol", Value::string(symbol)}, {"status", Value::string(exact ? "ready" : "unresolved")}, {"select", Value::string("unique")}, {"uses", Value::array()}});
    if (exact) { matcher.set("pattern", Value::string(pattern)); matcher.set("mask", Value::string(mask)); matcher.set("abi", object({{"kind", Value::string("detour")}, {"convention", Value::string("auto")}})); }
    if (offset_at != std::string::npos) matcher.set("addend", value_get(declaration, "offset"));
    matchers.push(std::move(matcher));
  }
  if (declarations.items.empty()) throw std::runtime_error("KMD source contains no declarations");
  Value layouts = layout_records(declarations);
  Value profile = object({{"format", Value::string("komodo-phoenix-matchers")}, {"version", Value::number_value(1)}, {"architecture", Value::string(architecture)}, {"target", Value::string(target)}, {"api", Value::string(api)}, {"imports", std::move(imports)}, {"contextApis", std::move(contexts)}, {"matchers", std::move(matchers)}, {"declarations", std::move(declarations)}, {"layouts", std::move(layouts)}});
  if (!image.empty()) profile.set("image", Value::string(image));
  return profile;
}
}  // namespace kmdo::kmd
