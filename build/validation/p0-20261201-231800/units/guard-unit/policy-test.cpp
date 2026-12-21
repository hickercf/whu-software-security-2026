#include "main.cpp"
#include <iostream>
#include <set>

int main() {
    const AllowRuleKey aWrite{12u, 9u, sec::GUARD_OP_FILE_WRITE};
    const AllowRuleKey aList{12u, 9u, sec::GUARD_OP_FILE_LIST};
    const AllowRuleKey otherS{12u, 10u, sec::GUARD_OP_FILE_LIST};
    const AllowRuleKey otherP{13u, 9u, sec::GUARD_OP_FILE_LIST};
    g_temp_allow_rules = {aWrite, otherS, otherP};
    if (g_temp_allow_rules.count(aList) != 0) return 1;
    g_temp_allow_rules.insert(aList);
    sec::GuardRequest e{};
    e.pid = 12;
    e.session_id = 9;
    e.op_type = sec::GUARD_OP_ROOT_CHANGED;
    HandleGuardRequest(e);
    if (g_temp_allow_rules != std::set<AllowRuleKey>{otherS, otherP}) return 2;
    e.op_type = sec::GUARD_OP_SESSION_END;
    e.session_id = 10;
    HandleGuardRequest(e);
    if (g_temp_allow_rules != std::set<AllowRuleKey>{otherP}) return 3;
    std::cout << "separate read/write keys; root change removed only matching process/session rules; disconnect cleared only target session\n";
    return 0;
}
