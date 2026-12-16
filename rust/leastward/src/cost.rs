//! The bound of a call's authorization (section 7.5): the compiler's
//! pattern model (section 5.6) with the values the call sends in place of
//! the item bounds.
//!
//! Each pattern check of the called tool, in every block, evaluates its
//! pattern once per string value of the call at its path (beneath it, for
//! an item check), and each evaluation costs `PATTERN_BASE_COST +
//! PATTERN_CHARACTER_COST × L` (`L` the pattern's characters) plus
//! `INPUT_BYTE_COST` per byte of the value. The pattern checks come from
//! the token's reading at verification (`decompiler::read_blocks`); checks
//! of other tools never reach their pattern, which the guard passes first.
//! A listing sends no values and needs no bound.

use biscuit_auth::builder::{Fact, Term};

use crate::compiler::{MAX_PATTERN_COST, PATTERN_BASE_COST, PATTERN_CHARACTER_COST};
use crate::decompiler::PatternCheck;
use crate::projection;

/// Cost of a pattern evaluation per byte of its input, in hundredths of a
/// microsecond: about 15 ns per byte measured on the reference machine,
/// for a pattern near `MAX_PATTERN_COST` (1.5 to 3 ns for most).
pub const INPUT_BYTE_COST: u64 = 2;
/// The most the pattern checks of one call may cost: a grant and a caveat
/// block, each at `MAX_PATTERN_COST` with its item bounds, and a tenth of
/// that for the bytes of the values they read.
pub const MAX_AUTHORIZATION_COST: u64 = 21 * MAX_PATTERN_COST / 10;

/// The cost of the pattern checks of `pattern_check_list` naming the
/// called tool, on the call's facts (`projection::get_fact_list`), summed
/// with saturation.
pub fn get_call_cost(
    pattern_check_list: &[PatternCheck],
    server: &str,
    tool: &str,
    fact_list: &[Fact],
) -> u64 {
    let mut cost: u64 = 0;
    for check in pattern_check_list {
        if check.server != server || check.tool != tool {
            continue;
        }

        let Term::Array(path) = projection::path_term(&check.path) else {
            unreachable!("a path term is an array");
        };
        let evaluation_cost =
            PATTERN_BASE_COST + PATTERN_CHARACTER_COST * check.pattern.chars().count() as u64;
        for fact in fact_list {
            let Some(length) = get_value_length(fact, &path, check.is_item_check) else {
                continue;
            };
            let input_cost = INPUT_BYTE_COST.saturating_mul(length as u64);
            cost = cost.saturating_add(evaluation_cost.saturating_add(input_cost));
        }
    }
    cost
}

/// The length in bytes of the string of an argument fact at `path`, or
/// beneath it when `is_item_check`; None for another fact or value.
fn get_value_length(fact: &Fact, path: &[Term], is_item_check: bool) -> Option<usize> {
    if fact.predicate.name != "mcp:arg" {
        return None;
    }

    let [Term::Array(fact_path), Term::Str(value)] = fact.predicate.terms.as_slice() else {
        return None;
    };
    let is_read = if is_item_check {
        fact_path.starts_with(path)
    } else {
        fact_path == path
    };
    is_read.then_some(value.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::PathStep;

    fn pattern_check(path: &[&str], is_item_check: bool) -> PatternCheck {
        PatternCheck {
            server: "srv".to_owned(),
            tool: "act".to_owned(),
            path: path
                .iter()
                .map(|key| PathStep::Key((*key).to_owned()))
                .collect(),
            is_item_check,
            pattern: "^a*$".to_owned(),
        }
    }

    fn arg_fact(path: Vec<PathStep>, value: &str) -> Fact {
        projection::make_fact(
            "mcp:arg",
            vec![projection::path_term(&path), Term::Str(value.to_owned())],
        )
    }

    #[test]
    fn values_at_the_path_are_counted() {
        let key = |key: &str| PathStep::Key(key.to_owned());
        let fact_list = vec![
            arg_fact(vec![key("s")], "aaaa"),
            arg_fact(vec![key("t")], "aa"),
            arg_fact(vec![key("a"), PathStep::Index(0)], "aaa"),
            arg_fact(vec![key("a"), PathStep::Index(1)], "a"),
        ];
        let evaluation = PATTERN_BASE_COST + 4 * PATTERN_CHARACTER_COST;

        let value_check = [pattern_check(&["s"], false)];
        assert_eq!(
            get_call_cost(&value_check, "srv", "act", &fact_list),
            evaluation + 4 * INPUT_BYTE_COST
        );

        let item_check = [pattern_check(&["a"], true)];
        assert_eq!(
            get_call_cost(&item_check, "srv", "act", &fact_list),
            2 * evaluation + 4 * INPUT_BYTE_COST
        );
        assert_eq!(get_call_cost(&item_check, "srv", "other", &fact_list), 0);
    }
}
