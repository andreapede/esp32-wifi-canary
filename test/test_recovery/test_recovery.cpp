#include <unity.h>
#include "canary_recovery.h"
using namespace canary;
void setUp() {}
void tearDown() {}

static void empty_then_restore() {
    RadioRecovery r = {};
    TEST_ASSERT_FALSE(r.record(false, 0));
    TEST_ASSERT_FALSE(r.record(false, 10000));
    TEST_ASSERT_FALSE(r.unavailable());
    TEST_ASSERT_TRUE(r.record(false, 20000));
    TEST_ASSERT_TRUE(r.unavailable());
    TEST_ASSERT_FALSE(r.record(true, 21000));
    TEST_ASSERT_FALSE(r.unavailable());
    TEST_ASSERT_EQUAL(1, r.attempts);
    TEST_ASSERT_EQUAL(0, r.failures);
}

static void repeated_outage() {
    RadioRecovery r = {};
    r.record(false, 1);
    r.record(false, 2);
    TEST_ASSERT_TRUE(r.record(false, 3));
    TEST_ASSERT_FALSE(r.record(false, 60002));
    TEST_ASSERT_TRUE(r.record(false, 60003));
    TEST_ASSERT_EQUAL(2, r.attempts);
}

static void cooldown_survives_rollover() {
    RadioRecovery r = {1, UINT32_MAX-9999, 3};
    TEST_ASSERT_FALSE(r.record(false, 49999));
    TEST_ASSERT_TRUE(r.record(false, 50000));
}

int main() {
    UNITY_BEGIN();
    RUN_TEST(empty_then_restore);
    RUN_TEST(repeated_outage);
    RUN_TEST(cooldown_survives_rollover);
    return UNITY_END();
}
