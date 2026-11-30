#include <cassert>
#include <cstdio>
#include <cstring>
#include <functional>
#include <iostream>
#include <memory>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <string>
#include <unistd.h>
#include <utility>
#include <vector>

#include "../common/constants.h"
#include "../common/contextmanager.h"
#include "../common/err.h"

#include "authtableentry.h"
#include "gatekeeper.h"
#include "map.h"
#include "map_factories.h"
#include "mru.h"
#include "quotas.h"
#include "storage.h"

using namespace std;

// Forward-declare the function for building a storage factory, so that we can
// create a storage object from this file, without having the implementation on
// hand.
Storage *storage_factory(const std::string &fname, size_t buckets);

/// MyGatekeeper is the student implementation of the Gatekeeper class
class MyGatekeeper : public Gatekeeper {
  /// The upload quota
  const size_t up_quota;

  /// The download quota
  const size_t down_quota;

  /// The requests quota
  const size_t req_quota;

  /// The number of seconds over which quotas are enforced
  const double quota_dur;

  /// The table for tracking the most recently used keys
  mru_manager *mru;

  /// A table for tracking quotas
  Map<string, Quotas *> *quota_table;

  /// The actual storage object
  Storage *my_storage;

public:
  /// Construct an empty object and specify the file from which it should be
  /// loaded.  To avoid exceptions and errors in the constructor, the act of
  /// loading data is separate from construction.
  ///
  /// @param fname   The name of the file to use for persistence
  /// @param buckets The number of buckets in the hash table
  /// @param upq     The upload quota
  /// @param dnq     The download quota
  /// @param rqq     The request quota
  /// @param qd      The quota duration
  /// @param top     The size of the "top keys" cache
  MyGatekeeper(const std::string &fname, size_t buckets, size_t upq, size_t dnq,
               size_t rqq, double qd, size_t top)
      : up_quota(upq), down_quota(dnq), req_quota(rqq), quota_dur(qd),
        mru(mru_factory(top)), quota_table(quotatable_factory(buckets)),
        my_storage(storage_factory(fname, buckets)) {}

  /// Destructor for the gatekeeper object.
  virtual ~MyGatekeeper() {
    // Step 1: every value in the quota table is a Quotas* that we created
    // with "new", so we must delete each one
    quota_table->do_all_readonly(
        [](const string &, Quotas *const &q) { delete q; }, []() {});

    // Step 2: delete the objects that the constructor created with "new"
    delete quota_table;
    delete mru;
    delete my_storage;
  }

  /// Helper: make sure that this user has a Quotas object in the quota table.
  /// If the user does not have one yet, create one.
  ///
  /// @param user The name of the user
  void make_quotas_if_needed(const string &user) {
    // Step 1: is the user already in the table?  If so, there is nothing to do
    bool found = quota_table->do_with_readonly(user, [](Quotas *const &) {});
    if (found) {
      return;
    }

    // Step 2: build a new Quotas object with one tracker for each quota
    Quotas *q = new Quotas();
    q->uploads = quota_factory(up_quota, quota_dur);
    q->downloads = quota_factory(down_quota, quota_dur);
    q->requests = quota_factory(req_quota, quota_dur);

    // Step 3: try to put it in the table.  insert() is atomic, so if another
    // thread added this user between Step 1 and now, insert() returns false.
    // In that case we just throw our copy away (this avoids a TOCTOU bug).
    bool added = quota_table->insert(user, q, []() {});
    if (!added) {
      delete q;
    }
  }

  /// Helper: charge one request against the user's request quota.
  ///
  /// The check happens inside do_with(), which holds the lock for this user's
  /// entry, so two threads can't both check and add at the same time.
  ///
  /// @param user The name of the user
  ///
  /// @return true if the request is allowed, false if the quota is used up
  bool check_request_quota(const string &user) {
    make_quotas_if_needed(user);
    bool allowed = false;
    quota_table->do_with(
        user, [&](Quotas *&q) { allowed = q->requests->check_add(1); });
    return allowed;
  }

  /// Helper: charge some bytes against the user's upload quota.
  ///
  /// @param user   The name of the user
  /// @param amount The number of bytes being uploaded
  ///
  /// @return true if the upload is allowed, false if the quota is used up
  bool check_upload_quota(const string &user, size_t amount) {
    make_quotas_if_needed(user);
    bool allowed = false;
    quota_table->do_with(
        user, [&](Quotas *&q) { allowed = q->uploads->check_add(amount); });
    return allowed;
  }

  /// Helper: charge some bytes against the user's download quota.
  ///
  /// @param user   The name of the user
  /// @param amount The number of bytes being downloaded
  ///
  /// @return true if the download is allowed, false if the quota is used up
  bool check_download_quota(const string &user, size_t amount) {
    make_quotas_if_needed(user);
    bool allowed = false;
    quota_table->do_with(
        user, [&](Quotas *&q) { allowed = q->downloads->check_add(amount); });
    return allowed;
  }

  /// Create a new entry in the Auth table.  If the user already exists, return
  /// an error.  Otherwise, create a salt, hash the password, and then save an
  /// entry with the username, salt, hashed password, and a zero-byte content.
  ///
  /// @param user The user name to register
  /// @param pass The password to associate with that user name
  ///
  /// @return A result tuple, as described in storage.h
  virtual result_t add_user(const string &user, const string &pass) {
    return my_storage->add_user(user, pass);
  }

  /// Set the data bytes for a user, but do so if and only if the password
  /// matches
  ///
  /// @param user    The name of the user whose content is being set
  /// @param pass    The password for the user, used to authenticate
  /// @param content The data to set for this user
  ///
  /// @return A result tuple, as described in storage.h
  virtual result_t set_user_data(const string &user, const string &pass,
                                 const vector<uint8_t> &content) {
    return my_storage->set_user_data(user, pass, content);
  }

  /// Return a copy of the user data for a user, but do so only if the password
  /// matches
  ///
  /// @param user The name of the user who made the request
  /// @param pass The password for the user, used to authenticate
  /// @param who  The name of the user whose content is being fetched
  ///
  /// @return A result tuple, as described in storage.h.  Note that "no data" is
  ///         an error
  virtual result_t get_user_data(const string &user, const string &pass,
                                 const string &who) {
    return my_storage->get_user_data(user, pass, who);
  }

  /// Return a newline-delimited string containing all of the usernames in the
  /// auth table
  ///
  /// @param user The name of the user who made the request
  /// @param pass The password for the user, used to authenticate
  ///
  /// @return A result tuple, as described in storage.h
  virtual result_t get_all_users(const string &user, const string &pass) {
    return my_storage->get_all_users(user, pass);
  }

  /// Authenticate a user
  ///
  /// @param user The name of the user who made the request
  /// @param pass The password for the user, used to authenticate
  ///
  /// @return A result tuple, as described in storage.h
  virtual result_t auth(const string &user, const string &pass) {
    return my_storage->auth(user, pass);
  }

  /// Create a new key/value mapping in the table
  ///
  /// @param user The name of the user who made the request
  /// @param pass The password for the user, used to authenticate
  /// @param key  The key whose mapping is being created
  /// @param val  The value to copy into the map
  ///
  /// @return A result tuple, as described in storage.h
  virtual result_t kv_insert(const string &user, const string &pass,
                             const string &key, const vector<uint8_t> &val) {
    // Step 1: make sure the user name and password are correct
    result_t login = my_storage->auth(user, pass);
    if (!login.succeeded) {
      return login;
    }

    // Step 2: every KV command counts as one request
    if (!check_request_quota(user)) {
      return {false, RES_ERR_QUOTA_REQ, {}};
    }

    // Step 3: the value being sent counts against the upload quota
    if (!check_upload_quota(user, val.size())) {
      return {false, RES_ERR_QUOTA_UP, {}};
    }

    // Step 4: do the insert.  If it works, the key becomes the most recently
    // used key.  (The lambda runs while storage still holds the key's lock.)
    return my_storage->kv_insert(user, pass, key, val,
                                 [&]() { mru->insert(key); });
  };

  /// Get a copy of the value to which a key is mapped
  ///
  /// @param user The name of the user who made the request
  /// @param pass The password for the user, used to authenticate
  /// @param key  The key whose value is being fetched
  ///
  /// @return A result tuple, as described in storage.h
  virtual result_t kv_get(const string &user, const string &pass,
                          const string &key) {
    // Step 1: make sure the user name and password are correct
    result_t login = my_storage->auth(user, pass);
    if (!login.succeeded) {
      return login;
    }

    // Step 2: every KV command counts as one request
    if (!check_request_quota(user)) {
      return {false, RES_ERR_QUOTA_REQ, {}};
    }

    // Step 3: do the get.  We only learn the size of the value once storage
    // finds it, so the download check happens inside the lambda.  If the
    // download is allowed, the key becomes the most recently used key.
    bool download_ok = true;
    result_t res = my_storage->kv_get(user, pass, key, [&](size_t size) {
      download_ok = check_download_quota(user, size);
      if (download_ok) {
        mru->insert(key);
      }
    });

    // Step 4: if the download quota said no, don't send the data back
    if (!download_ok) {
      return {false, RES_ERR_QUOTA_DOWN, {}};
    }
    return res;
  };

  /// Delete a key/value mapping
  ///
  /// @param user The name of the user who made the request
  /// @param pass The password for the user, used to authenticate
  /// @param key  The key whose value is being deleted
  ///
  /// @return A result tuple, as described in storage.h
  virtual result_t kv_delete(const string &user, const string &pass,
                             const string &key) {
    // Step 1: make sure the user name and password are correct
    result_t login = my_storage->auth(user, pass);
    if (!login.succeeded) {
      return login;
    }

    // Step 2: every KV command counts as one request
    if (!check_request_quota(user)) {
      return {false, RES_ERR_QUOTA_REQ, {}};
    }

    // Step 3: do the delete.  If it works, the key must leave the MRU list too
    return my_storage->kv_delete(user, pass, key, [&]() { mru->remove(key); });
  };

  /// Insert or update, so that the given key is mapped to the give value
  ///
  /// @param user The name of the user who made the request
  /// @param pass The password for the user, used to authenticate
  /// @param key  The key whose mapping is being upserted
  /// @param val  The value to copy into the map
  ///
  /// @return A result tuple, as described in storage.h.  Note that there are
  ///         two "OK" messages, depending on whether we get an insert or an
  ///         update.
  virtual result_t kv_upsert(const string &user, const string &pass,
                             const string &key, const vector<uint8_t> &val) {
    // Step 1: make sure the user name and password are correct
    result_t login = my_storage->auth(user, pass);
    if (!login.succeeded) {
      return login;
    }

    // Step 2: every KV command counts as one request
    if (!check_request_quota(user)) {
      return {false, RES_ERR_QUOTA_REQ, {}};
    }

    // Step 3: the value being sent counts against the upload quota
    if (!check_upload_quota(user, val.size())) {
      return {false, RES_ERR_QUOTA_UP, {}};
    }

    // Step 4: do the upsert.  If it works, the key becomes the most recently
    // used key.
    return my_storage->kv_upsert(user, pass, key, val,
                                 [&]() { mru->insert(key); });
  };

  /// Return all of the keys in the kv_store, as a "\n"-delimited string
  ///
  /// @param user The name of the user who made the request
  /// @param pass The password for the user, used to authenticate
  ///
  /// @return A result tuple, as described in storage.h
  virtual result_t kv_all(const string &user, const string &pass) {
    // Step 1: make sure the user name and password are correct
    result_t login = my_storage->auth(user, pass);
    if (!login.succeeded) {
      return login;
    }

    // Step 2: every KV command counts as one request
    if (!check_request_quota(user)) {
      return {false, RES_ERR_QUOTA_REQ, {}};
    }

    // Step 3: get the list of all keys
    result_t res = my_storage->kv_all(user, pass, []() {});
    if (!res.succeeded) {
      return res;
    }

    // Step 4: the size of the list counts against the download quota
    if (!check_download_quota(user, res.data.size())) {
      return {false, RES_ERR_QUOTA_DOWN, {}};
    }
    return res;
  };

  /// Return all of the keys in the kv_store's MRU cache, as a "\n"-delimited
  /// string
  ///
  /// @param user The name of the user who made the request
  /// @param pass The password for the user, used to authenticate
  ///
  /// @return A result tuple, as described in storage.h
  virtual result_t kv_top(const string &user, const string &pass) {
    // Step 1: make sure the user name and password are correct
    result_t login = my_storage->auth(user, pass);
    if (!login.succeeded) {
      return login;
    }

    // Step 2: every KV command counts as one request
    if (!check_request_quota(user)) {
      return {false, RES_ERR_QUOTA_REQ, {}};
    }

    // Step 3: get the most recently used keys, and copy the string into a
    // vector of bytes so that it can be sent back to the client
    string top_keys = mru->get();
    vector<uint8_t> data(top_keys.begin(), top_keys.end());

    // Step 4: the size of the list counts against the download quota
    if (!check_download_quota(user, data.size())) {
      return {false, RES_ERR_QUOTA_DOWN, {}};
    }

    // Step 5: if there are no keys in the list, there is no data to send
    if (data.size() == 0) {
      return {false, RES_ERR_NO_DATA, {}};
    }
    return {true, RES_OK, data};
  };

  /// Shut down the gatekeeper when the server stops.  This method needs to
  /// close any open files related to incremental persistence.  It also needs to
  /// clean up any state related to .so files.  This is only called when all
  /// threads have stopped accessing the Gatekeeper object.
  virtual void shutdown() { my_storage->shutdown(); }

  /// Write the entire Gatekeeper object to the file specified by this.filename.
  /// To ensure durability, Gatekeeper must be persisted in two steps.  First,
  /// it must be written to a temporary file (this.filename.tmp).  Then the
  /// temporary file can be renamed to replace the older version of the
  /// Gatekeeper object.
  ///
  /// @return A result tuple, as described in storage.h
  virtual result_t save_file() { return my_storage->save_file(); }

  /// Populate the Gatekeeper object by loading this.filename.  Note that load()
  /// begins by clearing the maps, so that when the call is complete, exactly
  /// and only the contents of the file are in the Gatekeeper object.
  ///
  /// @return A result tuple, as described in storage.h.  Note that a
  ///         non-existent file is not an error.
  virtual result_t load_file() { return my_storage->load_file(); }
};

/// Create an empty Gatekeeper object and specify the file from which it should
/// be loaded.  To avoid exceptions and errors in the constructor, the act of
/// loading data is separate from construction.
///
/// @param fname   The name of the file to use for persistence
/// @param buckets The number of buckets in the hash table
/// @param upq     The upload quota
/// @param dnq     The download quota
/// @param rqq     The request quota
/// @param qd      The quota duration
/// @param top     The size of the "top keys" cache
Gatekeeper *gatekeeper_factory(const std::string &fname, size_t buckets,
                               size_t upq, size_t dnq, size_t rqq, double qd,
                               size_t top) {
  return new MyGatekeeper(fname, buckets, upq, dnq, rqq, qd, top);
}
