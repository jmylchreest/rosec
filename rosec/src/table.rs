//! Shared layout for human-readable CLI tables.
use std::io::IsTerminal;

use comfy_table::{ColumnConstraint, ContentArrangement, Table, Width, presets::NOTHING};

pub(crate) fn print<R, C>(indent: &str, headers: &[&str], rows: impl IntoIterator<Item = R>)
where
    R: IntoIterator<Item = C>,
    C: AsRef<str>,
{
    let mut table = Table::new();
    table.load_preset(NOTHING);
    if !headers.is_empty() {
        table.set_header(headers.iter().copied());
    }
    for row in rows {
        table.add_row(
            row.into_iter()
                .map(|cell| comfy_table::Cell::new(cell.as_ref())),
        );
    }
    let tty = std::io::stdout().is_terminal();
    if tty {
        let width = crate::terminal_width().saturating_sub(indent.len());
        table
            .set_width(width as u16)
            .set_content_arrangement(ContentArrangement::Dynamic);
    }
    for (index, column) in table.column_iter_mut().enumerate() {
        column.set_padding((0, 2));
        if let Some(header) = headers.get(index) {
            column.set_constraint(ColumnConstraint::LowerBoundary(Width::Fixed(
                header.len() as u16 + 2,
            )));
        }
    }
    let bold = !headers.is_empty() && tty && std::env::var_os("NO_COLOR").is_none();
    for (index, line) in table.lines().enumerate() {
        let line = line.trim_end();
        if bold && index == 0 {
            println!("{indent}\x1b[1m{line}\x1b[0m");
        } else {
            println!("{indent}{line}");
        }
    }
}
