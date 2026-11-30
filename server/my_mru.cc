#include <deque>
#include <iostream>
#include <mutex>

#include "mru.h"

using namespace std;

/// my_mru maintains a listing of the K most recent elements that have been
/// given to it.  It can be used to produce a "top" listing of the most recently
/// accessed keys.
class my_mru : public mru_manager {
  /// A lock so that only one thread at a time can use the list
  mutex lock;

  /// The list of keys.  The FRONT of the deque is the most recently used key,
  /// and the BACK of the deque is the least recently used key.
  deque<string> mru_listing;

  /// The most keys we are allowed to remember
  size_t max_size;

  /// Helper: remove every copy of elt from the list.
  /// NOTE: the caller must already be holding the lock.
  void remove_without_locking(const string &elt) {
    size_t i = 0;
    while (i < mru_listing.size()) {
      if (mru_listing[i] == elt) {
        // erase it; everything after it shifts left, so DON'T move i forward
        mru_listing.erase(mru_listing.begin() + i);
      } else {
        i++; // not a match, look at the next spot
      }
    }
  }

public:
  /// Construct the mru_manager by specifying how many things it should track
  ///
  /// @param elements The number of elements that can be tracked
  my_mru(size_t elements) { max_size = elements; }

  /// Destruct the mru_manager
  ///
  /// The deque cleans up its own memory, so there is nothing to do here
  virtual ~my_mru() {}

  /// Insert an element into the mru_manager, making sure that (a) there are no
  /// duplicates, and (b) the manager holds no more than /max_size/ elements.
  ///
  /// @param elt The element to insert
  virtual void insert(const std::string &elt) {
    lock_guard<mutex> guard(lock); // unlocks automatically when we return

    // Step 1: if the key is already in the list, take it out (no duplicates)
    remove_without_locking(elt);

    // Step 2: put the key at the front, since it is now the most recent
    mru_listing.push_front(elt);

    // Step 3: if the list is too big, drop the oldest key from the back
    while (mru_listing.size() > max_size) {
      mru_listing.pop_back();
    }
  }

  /// Remove an instance of an element from the mru_manager.  This can leave the
  /// manager in a state where it has fewer than max_size elements in it.
  ///
  /// @param elt The element to remove
  virtual void remove(const std::string &elt) {
    lock_guard<mutex> guard(lock);
    remove_without_locking(elt);
  }

  /// Clear the mru_manager
  virtual void clear() {
    lock_guard<mutex> guard(lock);
    mru_listing.clear();
  }

  /// Produce a concatenation of the top entries, in order of popularity
  ///
  /// @return A newline-separated list of values
  virtual std::string get() {
    lock_guard<mutex> guard(lock);

    string result = "";
    for (size_t i = 0; i < mru_listing.size(); i++) {
      if (i > 0) {
        result = result + "\n"; // put a newline BETWEEN keys
      }
      result = result + mru_listing[i];
    }
    return result;
  }
};

/// Construct the mru_manager by specifying how many things it should track
///
/// @param elements The number of elements that can be tracked in MRU fashion
///
/// @return An mru manager object
mru_manager *mru_factory(size_t elements) { return new my_mru(elements); }
