// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_FRONTEND_QUERYCONTEXT_H
#define LIONS_FRONTEND_QUERYCONTEXT_H

#include "lions/Basic/Result.h"

#include <cstddef>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <variant>
#include <vector>

namespace lions::frontend {

enum class QueryErrorCode {
  EmptyQueryName,
  EmptyProvider,
  DuplicateProvider,
  ProviderNotFound,
  QueryIdentityConflict,
  CycleDetected,
  ProviderFailure,
};

struct QueryError final {
  QueryErrorCode code;
  std::string query_name;
  std::string key;
  std::string message;
  std::vector<std::string> cycle;
};

template <typename Value> using QueryResult = Result<Value, QueryError>;
using QueryRegistrationResult = QueryResult<std::monostate>;

class QueryContext;

template <typename Query>
using QueryProvider =
    std::function<QueryResult<typename Query::Value>(QueryContext &, const typename Query::Key &)>;

template <typename Query> inline unsigned char queryTypeToken = 0;

class QueryContext final {
public:
  QueryContext() = default;
  ~QueryContext() = default;

  QueryContext(const QueryContext &) = delete;
  QueryContext(QueryContext &&) = delete;
  QueryContext &operator=(const QueryContext &) = delete;
  QueryContext &operator=(QueryContext &&) = delete;

  template <typename Query>
  [[nodiscard]] QueryRegistrationResult registerProvider(QueryProvider<Query> provider) {
    const std::string name(Query::name());
    if (name.empty()) {
      return QueryRegistrationResult::failure(QueryError{
          QueryErrorCode::EmptyQueryName,
          name,
          {},
          "query names must be non-empty",
          {},
      });
    }
    if (!provider) {
      return QueryRegistrationResult::failure(QueryError{
          QueryErrorCode::EmptyProvider,
          name,
          {},
          "provider for query '" + name + "' is empty",
          {},
      });
    }

    const auto existing = providers_.find(name);
    if (existing != providers_.end()) {
      const bool same_identity = existing->second->type_token == &queryTypeToken<Query>;
      return QueryRegistrationResult::failure(QueryError{
          same_identity ? QueryErrorCode::DuplicateProvider : QueryErrorCode::QueryIdentityConflict,
          name,
          {},
          same_identity
              ? "provider already registered for query '" + name + "'"
              : "query name '" + name + "' is already bound to a different C++ query type",
          {},
      });
    }

    providers_.emplace(name, std::make_unique<ProviderModel<Query>>(std::move(provider)));
    return QueryRegistrationResult::success(std::monostate{});
  }

  template <typename Query>
  [[nodiscard]] QueryResult<typename Query::Value> get(const typename Query::Key &key) {
    const std::string name(Query::name());
    const std::string described_key(Query::describeKey(key));
    if (name.empty()) {
      return QueryResult<typename Query::Value>::failure(QueryError{
          QueryErrorCode::EmptyQueryName,
          name,
          described_key,
          "query names must be non-empty",
          {},
      });
    }
    const auto provider = providers_.find(name);
    if (provider == providers_.end()) {
      return QueryResult<typename Query::Value>::failure(QueryError{
          QueryErrorCode::ProviderNotFound,
          name,
          described_key,
          "no provider registered for query '" + name + "'",
          {},
      });
    }
    if (provider->second->type_token != &queryTypeToken<Query>) {
      return QueryResult<typename Query::Value>::failure(QueryError{
          QueryErrorCode::QueryIdentityConflict,
          name,
          described_key,
          "query name '" + name + "' is registered with a different C++ query type",
          {},
      });
    }

    std::size_t cycle_start = active_queries_.size();
    for (std::size_t index = 0; index < active_queries_.size(); ++index) {
      const ActiveQuery &active = active_queries_[index];
      if (active.type_token == &queryTypeToken<Query> &&
          *static_cast<const typename Query::Key *>(active.key_address) == key) {
        cycle_start = index;
        break;
      }
    }
    if (cycle_start != active_queries_.size()) {
      std::vector<std::string> cycle;
      for (std::size_t index = cycle_start; index < active_queries_.size(); ++index) {
        cycle.push_back(
            formatFrame(active_queries_[index].name, active_queries_[index].described_key));
      }
      cycle.push_back(formatFrame(name, described_key));

      std::string message = "query cycle detected: ";
      for (std::size_t index = 0; index < cycle.size(); ++index) {
        if (index != 0) {
          message += " -> ";
        }
        message += cycle[index];
      }
      return QueryResult<typename Query::Value>::failure(QueryError{
          QueryErrorCode::CycleDetected,
          name,
          described_key,
          std::move(message),
          std::move(cycle),
      });
    }

    active_queries_.push_back(ActiveQuery{
        &queryTypeToken<Query>,
        &key,
        name,
        described_key,
    });
    struct ActiveQueryGuard final {
      std::vector<ActiveQuery> &active_queries;
      ~ActiveQueryGuard() { active_queries.pop_back(); }
    } guard{active_queries_};

    auto *typed_provider = static_cast<ProviderModel<Query> *>(provider->second.get());
    return typed_provider->provider(*this, key);
  }

  [[nodiscard]] std::size_t providerCount() const noexcept { return providers_.size(); }

  [[nodiscard]] std::size_t activeQueryCount() const noexcept { return active_queries_.size(); }

private:
  struct ProviderBase {
    explicit ProviderBase(const void *query_type_token) : type_token(query_type_token) {}
    virtual ~ProviderBase() = default;

    const void *type_token;
  };

  template <typename Query> struct ProviderModel final : ProviderBase {
    explicit ProviderModel(QueryProvider<Query> query_provider)
        : ProviderBase(&queryTypeToken<Query>), provider(std::move(query_provider)) {}

    QueryProvider<Query> provider;
  };

  struct ActiveQuery final {
    const void *type_token;
    const void *key_address;
    std::string name;
    std::string described_key;
  };

  [[nodiscard]] static std::string formatFrame(std::string_view name, std::string_view key);

  std::unordered_map<std::string, std::unique_ptr<ProviderBase>> providers_;
  std::vector<ActiveQuery> active_queries_;
};

} // namespace lions::frontend

#endif
