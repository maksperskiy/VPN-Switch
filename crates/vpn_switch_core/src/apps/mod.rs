//! App matching helpers for cgroup/fwmark routing.

mod match_proc;

pub use match_proc::{
    classify_process, collect_app_rules, match_process, status_by_target, AppRule, ClassifiedPid,
    MatchInput,
};
