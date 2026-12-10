//! arrow-rs's Parquet command-line tools: the programs in `src/bin` of its parquet crate 60.2.0
//! (Apache-2.0: LICENSE-arrow-rs, NOTICE-arrow-rs), as applets of collabo-data-parquet. Each module is
//! one of them, its `fn main()` becomes `main(argv) -> exit status`; the program is picked by
//! the name it runs as (argv[0]).
//!
//!   parquet-concat             concatenate files of one schema, row group by row group
//!   parquet-fromcsv            CSV/TSV (plain or compressed) to Parquet, by a message schema
//!   parquet-index              a column's page index
//!   parquet-layout             the physical layout as JSON
//!   parquet-read               the rows, as text or JSON lines
//!   parquet-rewrite            read and write again with other writer settings
//!   parquet-rowcount           rows per file
//!   parquet-schema             the schema, or with -v all metadata
//!   parquet-show-bloom-filter  test values against a column's bloom filters
//!
//! They do what the originals do, with their texts, exit statuses and panics (the standard
//! panic message, then status 101). Where they differ: ZSTD comes from structured-zstd, not C
//! zstd (patches/parquet-60.2.0-zstd.patch), so ZSTD pages and parquet-fromcsv's ZSTD input go
//! through it and the compressed bytes are not C zstd's; a closed pipe on stdout ends the
//! program quietly (collabo-data's SIGPIPE), where the original panics.

mod cli;
mod concat;
mod fromcsv;
mod index;
mod layout;
mod read;
mod rewrite;
mod rowcount;
mod schema;
mod show_bloom_filter;

/// The names the tools answer to.
pub const APPLETS: &[&str] = &[
    "parquet-concat",
    "parquet-fromcsv",
    "parquet-index",
    "parquet-layout",
    "parquet-read",
    "parquet-rewrite",
    "parquet-rowcount",
    "parquet-schema",
    "parquet-show-bloom-filter",
];

/// The `name` and `version` clap shows (`--version`, the usage line without a binary name), as
/// the originals have them from their crate: parquet 60.2.0.
const NAME: &str = "parquet";
const VERSION: &str = env!("CARGO_PKG_VERSION");
const AUTHOR: &str = "Apache Arrow <dev@arrow.apache.org>";

/// Runs the tool argv[0] names; returns its exit status.
pub fn main(argv: Vec<String>) -> i32 {
    // The originals are built to unwind: a panic prints the standard message and the program
    // ends with status 101. Built here to abort, the hook prints it and exits the same way.
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        default_hook(info);
        std::process::exit(101);
    }));
    let name = argv.first().map(|p| p.rsplit('/').next().unwrap_or(p).to_string()).unwrap_or_default();
    match name.as_str() {
        "parquet-concat" => concat::main(argv),
        "parquet-fromcsv" => fromcsv::main(argv),
        "parquet-index" => index::main(argv),
        "parquet-layout" => layout::main(argv),
        "parquet-read" => read::main(argv),
        "parquet-rewrite" => rewrite::main(argv),
        "parquet-rowcount" => rowcount::main(argv),
        "parquet-schema" => schema::main(argv),
        "parquet-show-bloom-filter" => show_bloom_filter::main(argv),
        _ => {
            eprintln!("collabo-parquet: no tool named {name}; tools: {}", APPLETS.join(" "));
            1
        }
    }
}

/// What a `fn main() -> Result<(), E>` does with its result: an error is written as
/// `Error: {e:?}` to stderr and the status is 1.
fn exit_status<E: std::fmt::Debug>(result: Result<(), E>) -> i32 {
    match result {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("Error: {e:?}");
            1
        }
    }
}
