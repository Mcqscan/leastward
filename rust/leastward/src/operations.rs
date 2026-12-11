//! The length of a token's expressions (sections 7.1 and 7.5): the
//! operations of the longest expression of each block, which verification
//! caps at `resource_server::MAX_EXPRESSION_OPS`.
//!
//! Blocks are read as written, from the token's signed bytes (Biscuit's
//! protobuf form), the only reading of blocks the core does not make
//! through Biscuit's API: the rules and checks of each block, with their
//! expressions as lists of operations. Nothing else is read there.

use biscuit_auth::datalog::Op;
use biscuit_auth::error::{Format, Token};
use biscuit_auth::format::{convert, schema as proto};
use biscuit_auth::Biscuit;
use prost::Message;

/// One block of a token, as far as the operation count reads it.
#[derive(Clone, Debug, Default)]
pub struct BlockContent {
    /// The operations of its longest expression (`count_operations`), in
    /// its rules and checks; 0 without any.
    pub longest_expression: usize,
}

fn format_error(message: String) -> Token {
    Token::Format(Format::BlockDeserializationError(message))
}

/// The blocks of a verified token, as written, the authority block first.
pub fn read_block_list(token: &Biscuit) -> Result<Vec<BlockContent>, Token> {
    let data = token.to_vec()?;
    let container = proto::Biscuit::decode(&data[..])
        .map_err(|error| format_error(format!("token: {error}")))?;
    let mut content_list = Vec::new();
    for signed in std::iter::once(&container.authority).chain(&container.blocks) {
        let block = proto::Block::decode(&signed.block[..])
            .map_err(|error| format_error(format!("block: {error}")))?;
        let written = convert::proto_block_to_token_block(&block, None)?;
        let longest_expression = written
            .rules
            .iter()
            .chain(written.checks.iter().flat_map(|check| &check.queries))
            .flat_map(|rule| &rule.expressions)
            .map(|expression| count_operations(&expression.ops))
            .max()
            .unwrap_or(0);
        content_list.push(BlockContent { longest_expression });
    }
    Ok(content_list)
}

/// The operations of an expression, a closure counting one and those of
/// its body (section 7.5).
pub fn count_operations(op_list: &[Op]) -> usize {
    op_list
        .iter()
        .map(|op| match op {
            Op::Closure(_, body) => 1 + count_operations(body),
            _ => 1,
        })
        .sum()
}
