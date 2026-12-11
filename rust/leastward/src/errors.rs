//! Errors of the profile's operations: projection refusals, invalid
//! requests, and the compiler's refusals of a policy.

use std::fmt;

use crate::schema::PathStep;

/// Why a value cannot be projected into a fact (section 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProjectionCode {
    WrongType,
    TooPrecise,
    OutOfRange,
    InvalidDateTime,
}

impl ProjectionCode {
    pub fn as_str(&self) -> &'static str {
        match self {
            ProjectionCode::WrongType => "wrong_type",
            ProjectionCode::TooPrecise => "too_precise",
            ProjectionCode::OutOfRange => "out_of_range",
            ProjectionCode::InvalidDateTime => "invalid_date_time",
        }
    }
}

/// A value that cannot be projected; for call arguments, with the path of
/// the value and the type set of its node (sorted, empty when untyped).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProjectionError {
    pub code: ProjectionCode,
    pub message: String,
    pub path: Option<Vec<PathStep>>,
    pub type_list: Vec<&'static str>,
}

impl ProjectionError {
    pub fn new(code: ProjectionCode, message: impl Into<String>) -> Self {
        ProjectionError {
            code,
            message: message.into(),
            path: None,
            type_list: Vec::new(),
        }
    }
}

impl fmt::Display for ProjectionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for ProjectionError {}

/// Why a request is refused before any projection: answered as an invalid
/// request (a JSON-RPC error), never as a refusal of the token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InvalidRequestCode {
    DuplicateName,
    Surrogate,
    TooDeep,
    InvalidParams,
}

impl InvalidRequestCode {
    pub fn as_str(&self) -> &'static str {
        match self {
            InvalidRequestCode::DuplicateName => "duplicate_name",
            InvalidRequestCode::Surrogate => "surrogate",
            InvalidRequestCode::TooDeep => "too_deep",
            InvalidRequestCode::InvalidParams => "invalid_params",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvalidRequestError {
    pub code: InvalidRequestCode,
    pub message: String,
}

impl InvalidRequestError {
    pub fn new(code: InvalidRequestCode, message: impl Into<String>) -> Self {
        InvalidRequestError {
            code,
            message: message.into(),
        }
    }
}

impl fmt::Display for InvalidRequestError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for InvalidRequestError {}

/// Why the compiler refuses a policy (section 5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyCode {
    /// The JSON form of a policy is malformed.
    JsonForm,
    /// A parameter of a constraint has the wrong type or is empty.
    InvalidParameter,
    /// A string written into a block holds `"`, `\`, a line break or a
    /// lone surrogate.
    ParameterRule,
    /// A parameter of a typed string constraint is outside its grammar.
    ParameterGrammar,
    /// A policy names a tool without an inputSchema.
    NoSchema,
    /// A constraint's path is not an argument of the schema.
    UnknownPath,
    /// A constraint's argument has no type.
    UntypedArgument,
    /// A scalar constraint on an argument that may be an object or an array.
    NotScalar,
    /// A constraint, value or bound of another type than its argument.
    WrongType,
    /// A bound constraint without any bound.
    NoBounds,
    /// A lower bound above the upper bound.
    EmptyRange,
    /// A date-time value or bound with a sub-second part.
    SubSecondDateTime,
    /// A value or bound that cannot be projected like an argument.
    UnprojectableValue,
    /// The path of a budget reaches array items.
    BudgetPath,
    /// Two budgets of one block on the same tool and path.
    DuplicateBudget,
    /// The regex checks of a block would exceed its cost budget.
    CostLimit,
    /// A grant or caveat block without policies.
    EmptyBlock,
    /// An expiry that is not an aware date-time.
    BadExpiry,
    /// A caveat block declaring a budget, compiled without its index.
    BlockIndex,
}

impl PolicyCode {
    pub const ALL: [PolicyCode; 19] = [
        PolicyCode::JsonForm,
        PolicyCode::InvalidParameter,
        PolicyCode::ParameterRule,
        PolicyCode::ParameterGrammar,
        PolicyCode::NoSchema,
        PolicyCode::UnknownPath,
        PolicyCode::UntypedArgument,
        PolicyCode::NotScalar,
        PolicyCode::WrongType,
        PolicyCode::NoBounds,
        PolicyCode::EmptyRange,
        PolicyCode::SubSecondDateTime,
        PolicyCode::UnprojectableValue,
        PolicyCode::BudgetPath,
        PolicyCode::DuplicateBudget,
        PolicyCode::CostLimit,
        PolicyCode::EmptyBlock,
        PolicyCode::BadExpiry,
        PolicyCode::BlockIndex,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            PolicyCode::JsonForm => "json_form",
            PolicyCode::InvalidParameter => "invalid_parameter",
            PolicyCode::ParameterRule => "parameter_rule",
            PolicyCode::ParameterGrammar => "parameter_grammar",
            PolicyCode::NoSchema => "no_schema",
            PolicyCode::UnknownPath => "unknown_path",
            PolicyCode::UntypedArgument => "untyped_argument",
            PolicyCode::NotScalar => "not_scalar",
            PolicyCode::WrongType => "wrong_type",
            PolicyCode::NoBounds => "no_bounds",
            PolicyCode::EmptyRange => "empty_range",
            PolicyCode::SubSecondDateTime => "sub_second_date_time",
            PolicyCode::UnprojectableValue => "unprojectable_value",
            PolicyCode::BudgetPath => "budget_path",
            PolicyCode::DuplicateBudget => "duplicate_budget",
            PolicyCode::CostLimit => "cost_limit",
            PolicyCode::EmptyBlock => "empty_block",
            PolicyCode::BadExpiry => "bad_expiry",
            PolicyCode::BlockIndex => "block_index",
        }
    }
}

/// A policy the compiler refuses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyError {
    pub code: PolicyCode,
    pub message: String,
}

impl PolicyError {
    pub fn new(code: PolicyCode, message: impl Into<String>) -> Self {
        PolicyError {
            code,
            message: message.into(),
        }
    }
}

impl fmt::Display for PolicyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for PolicyError {}
