#pragma once

#include <string>
#include <utility>
#include <vector>

namespace kmdo::kmd {
struct Value {
  enum class Kind { null_value, string, number, boolean, array, object };
  Kind kind = Kind::null_value;
  std::string text;
  double number = 0;
  bool boolean = false;
  std::vector<Value> items;
  std::vector<std::string> keys;
  std::vector<Value> values;

  static Value string(std::string value) { Value out; out.kind = Kind::string; out.text = std::move(value); return out; }
  static Value number_value(double value) { Value out; out.kind = Kind::number; out.number = value; return out; }
  static Value boolean_value(bool value) { Value out; out.kind = Kind::boolean; out.boolean = value; return out; }
  static Value array() { Value out; out.kind = Kind::array; return out; }
  static Value object() { Value out; out.kind = Kind::object; return out; }

  void set(std::string key, Value value) {
    for (size_t index = 0; index < keys.size(); ++index) if (keys[index] == key) { values[index] = std::move(value); return; }
    keys.push_back(std::move(key));
    values.push_back(std::move(value));
  }
  void push(Value value) { items.push_back(std::move(value)); }
};

inline Value object(std::initializer_list<std::pair<std::string, Value>> values) {
  Value out = Value::object();
  for (const auto& entry : values) out.set(entry.first, entry.second);
  return out;
}
inline Value strings(const std::vector<std::string>& values) {
  Value out = Value::array();
  for (const auto& value : values) out.push(Value::string(value));
  return out;
}
inline Value value_get(const Value& value, const std::string& key) {
  for (size_t index = 0; index < value.keys.size(); ++index)
    if (value.keys[index] == key) return value.values[index];
  return {};
}
}  // namespace kmdo::kmd
