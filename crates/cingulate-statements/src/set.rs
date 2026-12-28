use crate::{statement::Kind, SetError, SetProblem, Statement};

/// The statements of one card, checked against each other.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatementSet {
    statements: Vec<Statement>,
}

impl StatementSet {
    /// Read a card's entries `(request_id, statement_b64url)` in their order.
    ///
    /// The statements must fit on one page: one vault, one asking computer, and
    /// one asker. If any of them can't be read, the whole card can't: never show
    /// the rest without it.
    pub fn decode<'a>(
        entries: impl IntoIterator<Item = (&'a str, &'a str)>,
    ) -> Result<Self, SetError> {
        const MAX_STATEMENTS: usize = 16;
        let entries: Vec<_> = entries.into_iter().take(MAX_STATEMENTS + 1).collect();
        if entries.is_empty() || entries.len() > MAX_STATEMENTS {
            return Err(SetError {
                index: None,
                error: SetProblem::Count,
            });
        }
        let mut statements: Vec<Statement> = Vec::with_capacity(entries.len());
        for (index, (request_id, encoded)) in entries.into_iter().enumerate() {
            let statement = add(&statements, request_id, encoded).map_err(|error| SetError {
                index: Some(index),
                error,
            })?;
            statements.push(statement);
        }
        Ok(Self { statements })
    }

    /// In the card's order.
    pub fn statements(&self) -> &[Statement] {
        &self.statements
    }

    /// The earliest end of the statements, which is the card's end.
    pub fn expires_at_ms(&self) -> u64 {
        self.statements
            .iter()
            .map(Statement::expires_at_ms)
            .min()
            .expect("a set has at least one statement")
    }
}

/// A set of one. A `grant` card carries its request alone, as
/// `local_statement_b64url` without a request id beside it, so there is no entry
/// to give to [`StatementSet::decode`]. One statement contradicts no other.
impl From<Statement> for StatementSet {
    fn from(statement: Statement) -> Self {
        Self {
            statements: vec![statement],
        }
    }
}

fn add(earlier: &[Statement], request_id: &str, encoded: &str) -> Result<Statement, SetProblem> {
    let statement = Statement::decode_b64url(encoded).map_err(SetProblem::Statement)?;
    if statement.request_id() != request_id {
        return Err(SetProblem::RequestId);
    }
    if earlier.iter().any(|other| other.request_id() == request_id) {
        return Err(SetProblem::Repeated);
    }
    let Some(first) = earlier.first() else {
        return Ok(statement);
    };
    let same = first.relation(&statement);
    let must_be_alone = matches!(statement.kind(), Kind::VaultAccess | Kind::RecoveryTransfer);
    let problem = if !same.kind || must_be_alone {
        SetProblem::Mixed
    } else if !same.vault {
        SetProblem::Vault
    } else if !same.asking_computer {
        SetProblem::AskingComputer
    } else if !same.asker {
        SetProblem::Asker
    } else if !same.mode {
        SetProblem::Mode
    } else {
        return Ok(statement);
    };
    Err(problem)
}
