#pragma once

#include "ml_parser.hpp"
#include "query_parser.hpp"

namespace kmdo::kmd {
inline bool is_ml_source(const std::string& source) {
  return source.find("extern ") != std::string::npos || source.find("type ") != std::string::npos || source.find("[@abi(") != std::string::npos || source.find("[@repr(") != std::string::npos;
}
inline Value parse_source(const std::string& source, const std::string& api, const std::string& target) {
  return is_ml_source(source) ? parse_ml(source, api, target) : parse_query(source, api, target);
}
}  // namespace kmdo::kmd
