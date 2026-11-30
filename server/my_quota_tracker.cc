// http://www.cplusplus.com/reference/ctime/time/ is helpful here
#include <ctime>
#include <deque>
#include <iostream>
#include <memory>

#include "quota_tracker.h"

using namespace std;

/// quota_tracker stores time-ordered information about events.  It can count
/// events within a pre-set, fixed time threshold, to decide if a new event can
/// be allowed without violating a quota.
class my_quota_tracker : public quota_tracker {
  /// An event is one thing the user did: WHEN they did it, and HOW MUCH it cost
  struct event {
    time_t when;  // the time of the event (in seconds)
    size_t amnt;  // the amount (bytes, or 1 for a request)
  };

  /// All recent events, oldest at the front, newest at the back
  deque<event> events;

  /// The maximum total amount allowed during one time window
  size_t q_amnt;

  /// The length of the time window, in seconds
  double q_dur;

public:
  /// Construct a tracker that limits usage to quota_amount per quota_duration
  /// seconds
  ///
  /// @param amount   The maximum amount of service
  /// @param duration The time over which the service maximum can be spread out
  my_quota_tracker(size_t amount, double duration) {
    q_amnt = amount;
    q_dur = duration;
  }

  /// Destruct a quota tracker
  ///
  /// The deque cleans up its own memory, so there is nothing to do here
  virtual ~my_quota_tracker() {}

  /// Decide if a new event is permitted, and if so, add it.  The attempt is
  /// allowed if it could be added to events, while ensuring that the sum of
  /// amounts for all events within the duration is less than q_amnt.
  ///
  /// NOTE: this object has no lock of its own.  The gatekeeper only calls
  /// check_add() while holding the quota_table's lock for this user, so two
  /// threads can never be inside check_add() for the same user at once.
  ///
  /// @param amount The amount of the new request
  ///
  /// @return false if the amount could not be added without violating the
  ///         quota, true if the amount was added while preserving the quota
  virtual bool check_add(size_t amount) {
    time_t now = time(NULL);

    // Step 1: throw away old events that are outside the time window.
    // The oldest events are at the front, so we keep popping from the front.
    while (!events.empty() && difftime(now, events.front().when) >= q_dur) {
      events.pop_front();
    }

    // Step 2: add up everything the user has used in the current window
    size_t total = 0;
    for (size_t i = 0; i < events.size(); i++) {
      total = total + events[i].amnt;
    }

    // Step 3: if the new amount would go over the quota, say no
    if (total + amount > q_amnt) {
      return false;
    }

    // Step 4: otherwise, remember this event and say yes
    event e;
    e.when = now;
    e.amnt = amount;
    events.push_back(e);
    return true;
  }
};

/// Construct a tracker that limits usage to quota_amount per quota_duration
/// seconds
///
/// @param amount   The maximum amount of service
/// @param duration The time over which the service maximum can be spread out
quota_tracker *quota_factory(size_t amount, double duration) {
  return new my_quota_tracker(amount, duration);
}
