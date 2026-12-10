//! collabo-data: the guest's data format tools, as busybox does it. The image links each tool's
//! name to the binary that holds it (/usr/bin/jq -> collabo-data); run under another name, the
//! first argument names the tool (`collabo-data plutil -p Info.plist`). Each tool is its own
//! crate, with a `main(argv) -> exit status`. This binary holds the light ones:
//!
//!   jq         the JSON processor (../jq)
//!   plutil     property lists: XML, binary, JSON, OpenStep (../plutil)
//!   yq         YAML, JSON, XML, ... (../yq)
//!
//! and hands the others to their binaries (multicall.rs): collabo-data-parquet (parquet.rs) has
//! arrow-rs's parquet-* tools (../parquet), which would make this one four times larger.

mod multicall;

fn main() {
    multicall::main("collabo-data", |name, argv| match name {
        "jq" => collabo_jq::main(argv),
        "plutil" => collabo_plutil::main(argv),
        "yq" => collabo_yq::main(argv),
        _ => unreachable!(),
    })
}
