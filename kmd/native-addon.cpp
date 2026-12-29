#include <node_api.h>
#include "native/module_loader.hpp"

#include <cstdint>
#include <exception>
#include <string>

namespace {
napi_value string_value(napi_env env, const std::string& value) {
  napi_value out;
  napi_create_string_utf8(env, value.data(), value.size(), &out);
  return out;
}

std::string read_string(napi_env env, napi_value value);

napi_value to_napi(napi_env env, const kmdo::kmd::Value& value) {
  napi_value out = nullptr;
  switch (value.kind) {
    case kmdo::kmd::Value::Kind::null_value:
      napi_get_null(env, &out);
      break;
    case kmdo::kmd::Value::Kind::string:
      out = string_value(env, value.text);
      break;
    case kmdo::kmd::Value::Kind::number:
      napi_create_double(env, value.number, &out);
      break;
    case kmdo::kmd::Value::Kind::boolean:
      napi_get_boolean(env, value.boolean, &out);
      break;
    case kmdo::kmd::Value::Kind::array:
      napi_create_array_with_length(env, value.items.size(), &out);
      for (uint32_t index = 0; index < value.items.size(); ++index)
        napi_set_element(env, out, index, to_napi(env, value.items[index]));
      break;
    case kmdo::kmd::Value::Kind::object:
      napi_create_object(env, &out);
      for (size_t index = 0; index < value.keys.size(); ++index)
        napi_set_named_property(env, out, value.keys[index].c_str(), to_napi(env, value.values[index]));
      break;
  }
  return out;
}

kmdo::kmd::Value from_napi(napi_env env, napi_value value) {
  napi_valuetype type;
  if (napi_typeof(env, value, &type) != napi_ok) throw std::runtime_error("Cannot inspect KMD value");
  if (type == napi_undefined || type == napi_null) return {};
  if (type == napi_string) return kmdo::kmd::Value::string(read_string(env, value));
  if (type == napi_boolean) {
    bool result = false;
    napi_get_value_bool(env, value, &result);
    return kmdo::kmd::Value::boolean_value(result);
  }
  if (type == napi_number) {
    double result = 0;
    napi_get_value_double(env, value, &result);
    return kmdo::kmd::Value::number_value(result);
  }
  if (type != napi_object) throw std::runtime_error("KMD values must contain only data properties");
  bool is_array = false;
  napi_is_array(env, value, &is_array);
  if (is_array) {
    uint32_t length = 0;
    napi_get_array_length(env, value, &length);
    auto output = kmdo::kmd::Value::array();
    for (uint32_t index = 0; index < length; ++index) {
      napi_value item;
      napi_get_element(env, value, index, &item);
      output.push(from_napi(env, item));
    }
    return output;
  }
  napi_value names;
  napi_get_property_names(env, value, &names);
  uint32_t length = 0;
  napi_get_array_length(env, names, &length);
  auto output = kmdo::kmd::Value::object();
  for (uint32_t index = 0; index < length; ++index) {
    napi_value key;
    napi_get_element(env, names, index, &key);
    const auto name = read_string(env, key);
    napi_value item;
    napi_get_named_property(env, value, name.c_str(), &item);
    output.set(name, from_napi(env, item));
  }
  return output;
}

std::string read_string(napi_env env, napi_value value) {
  size_t size = 0;
  napi_get_value_string_utf8(env, value, nullptr, 0, &size);
  std::string output(size + 1, '\0');
  napi_get_value_string_utf8(env, value, output.data(), output.size(), &size);
  output.resize(size);
  return output;
}

napi_value parse(napi_env env, napi_callback_info info) {
  size_t argc = 3;
  napi_value argv[3];
  if (napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr) != napi_ok || argc < 1) {
    napi_throw_type_error(env, nullptr, "parse expects source and optional API and target defaults");
    return nullptr;
  }
  napi_valuetype source_type;
  if (napi_typeof(env, argv[0], &source_type) != napi_ok || source_type != napi_string) {
    napi_throw_type_error(env, nullptr, "KMD source must be text");
    return nullptr;
  }
  const auto source = read_string(env, argv[0]);
  const auto api = argc > 1 ? read_string(env, argv[1]) : "UIAPI";
  const auto target = argc > 2 ? read_string(env, argv[2]) : "discord-phoenix-rust-gpui";
  try {
    return to_napi(env, kmdo::kmd::parse_source(source, api, target));
  } catch (const std::exception& error) {
    napi_throw_error(env, nullptr, error.what());
    return nullptr;
  }
}

napi_value load_modules(napi_env env, napi_callback_info info) {
  size_t argc = 4;
  napi_value argv[4];
  if (napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr) != napi_ok || argc < 2) {
    napi_throw_type_error(env, nullptr, "load expects an entry path, API folder, and optional API and target defaults");
    return nullptr;
  }
  napi_valuetype entry_type;
  napi_valuetype root_type;
  if (napi_typeof(env, argv[0], &entry_type) != napi_ok || entry_type != napi_string || napi_typeof(env, argv[1], &root_type) != napi_ok || root_type != napi_string) {
    napi_throw_type_error(env, nullptr, "KMD module paths must be text");
    return nullptr;
  }
  const auto entry = read_string(env, argv[0]);
  const auto root = read_string(env, argv[1]);
  const auto api = argc > 2 ? read_string(env, argv[2]) : "UIAPI";
  const auto target = argc > 3 ? read_string(env, argv[3]) : "discord-phoenix-rust-gpui";
  try {
    return to_napi(env, kmdo::kmd::load_module(entry, root, api, target));
  } catch (const std::exception& error) {
    napi_throw_error(env, nullptr, error.what());
    return nullptr;
  }
}

napi_value overlay(napi_env env, napi_callback_info info) {
  size_t argc = 3;
  napi_value argv[3];
  if (napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr) != napi_ok || argc < 3) {
    napi_throw_type_error(env, nullptr, "overlay expects a profile, matcher id, and replacement matcher");
    return nullptr;
  }
  try {
    return to_napi(env, kmdo::kmd::overlay_matcher(from_napi(env, argv[0]), read_string(env, argv[1]), from_napi(env, argv[2])));
  } catch (const std::exception& error) {
    napi_throw_error(env, nullptr, error.what());
    return nullptr;
  }
}

napi_value replace_matchers(napi_env env, napi_callback_info info) {
  size_t argc = 2;
  napi_value argv[2];
  if (napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr) != napi_ok || argc < 2) {
    napi_throw_type_error(env, nullptr, "replaceMatchers expects a profile and matcher array");
    return nullptr;
  }
  try {
    return to_napi(env, kmdo::kmd::replace_matchers(from_napi(env, argv[0]), from_napi(env, argv[1])));
  } catch (const std::exception& error) {
    napi_throw_error(env, nullptr, error.what());
    return nullptr;
  }
}
}  // namespace

NAPI_MODULE_INIT() {
  napi_value function;
  napi_create_function(env, "parse", NAPI_AUTO_LENGTH, parse, nullptr, &function);
  napi_set_named_property(env, exports, "parse", function);
  napi_create_function(env, "load", NAPI_AUTO_LENGTH, load_modules, nullptr, &function);
  napi_set_named_property(env, exports, "load", function);
  napi_create_function(env, "overlay", NAPI_AUTO_LENGTH, overlay, nullptr, &function);
  napi_set_named_property(env, exports, "overlay", function);
  napi_create_function(env, "replaceMatchers", NAPI_AUTO_LENGTH, replace_matchers, nullptr, &function);
  napi_set_named_property(env, exports, "replaceMatchers", function);
  return exports;
}
