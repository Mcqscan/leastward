"""Error codes of the policies the compiler refuses.

Every refusal of `leastward.caveats` (parsing the JSON form, the constraints'
own parameter checks, compiling against the tools' schemas) raises a
`PolicyError` whose `code` says why, so callers (the issuer, Studio,
conformance runners) can tell the reasons apart without reading the message,
which is free text for people.

Implementation details:
    - the codes are part of the profile (section 5.7): each conformance
      vector of the `rejection` family names one as its `class`.

Usage tips:
    from leastward.caveats import errors

    try:
        cv.compile_grant_block(policy_list, schema_dict)
    except errors.PolicyError as error:
        print(error.code)  # e.g. "unknown_path"
"""

# the JSON form is malformed (json_form)
JSON_FORM = "json_form"
# a parameter of a Python-built constraint has the wrong type or is empty;
# the JSON form makes these checks first (a non-boolean flag, a negative
# count or path index, an empty name), so only policies built in Python
# reach it
INVALID_PARAMETER = "invalid_parameter"
# a string written into a block holds `"`, `\` or a line break
PARAMETER_RULE = "parameter_rule"
# a parameter of a typed string constraint is outside its grammar
PARAMETER_GRAMMAR = "parameter_grammar"
# a policy names a tool without an inputSchema
NO_SCHEMA = "no_schema"
# a constraint's path is not an argument of the schema
UNKNOWN_PATH = "unknown_path"
# a constraint's argument has no type
UNTYPED_ARGUMENT = "untyped_argument"
# a scalar constraint on an argument that may be an object or an array
NOT_SCALAR = "not_scalar"
# a constraint, value or bound of another type than its argument
WRONG_TYPE = "wrong_type"
# a bound constraint without any bound
NO_BOUNDS = "no_bounds"
# a lower bound above the upper bound (`between`, `date_range`)
EMPTY_RANGE = "empty_range"
# a date-time value or bound with a sub-second part
SUB_SECOND_DATE_TIME = "sub_second_date_time"
# a value or bound that cannot be projected like an argument
UNPROJECTABLE_VALUE = "unprojectable_value"
# the path of a budget reaches array items: several amounts per call
BUDGET_PATH = "budget_path"
# two budgets of one block on the same tool and path: one ledger key
DUPLICATE_BUDGET = "duplicate_budget"
# the regex checks of a block would exceed its cost budget
COST_LIMIT = "cost_limit"
# a grant or caveat block without policies: it would allow no tool
EMPTY_BLOCK = "empty_block"
# an expiry that is not an aware datetime
BAD_EXPIRY = "bad_expiry"
# a caveat block declaring a budget, compiled without the index it will have
BLOCK_INDEX = "block_index"

CODE_LIST = [JSON_FORM, INVALID_PARAMETER, PARAMETER_RULE, PARAMETER_GRAMMAR, NO_SCHEMA,
             UNKNOWN_PATH, UNTYPED_ARGUMENT, NOT_SCALAR, WRONG_TYPE, NO_BOUNDS,
             EMPTY_RANGE, SUB_SECOND_DATE_TIME, UNPROJECTABLE_VALUE, BUDGET_PATH,
             DUPLICATE_BUDGET, COST_LIMIT, EMPTY_BLOCK, BAD_EXPIRY, BLOCK_INDEX]


class PolicyError(ValueError):
    """A policy the compiler refuses; `code` (one of `CODE_LIST`) says why.

    A `ValueError`, so that callers catching `ValueError` keep working; the
    message is unchanged.
    """

    def __init__(self, code, message):
        super().__init__(message)
        self.code = code
