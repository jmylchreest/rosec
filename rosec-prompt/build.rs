use std::fs;
use std::path::Path;

mod build_info {
    include!("../build_info.rs");
}

fn main() {
    build_info::main();

    let manifest_dir = std::env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR");
    let locale_dir = Path::new(&manifest_dir).join("locales");
    println!("cargo:rerun-if-changed={}", locale_dir.display());

    let mut files = fs::read_dir(&locale_dir)
        .expect("read locale directory")
        .map(|entry| entry.expect("read locale entry").path())
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "json")
        })
        .collect::<Vec<_>>();
    files.sort();
    assert!(
        files
            .iter()
            .any(|path| path.file_stem().is_some_and(|stem| stem == "en")),
        "locales/en.json is required as the fallback catalog"
    );

    let mut generated = String::from("pub(super) const CATALOG_SOURCES: &[(&str, &str)] = &[\n");
    for path in files {
        let language = path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .expect("locale filename must be UTF-8");
        assert!(
            language
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'),
            "locale filenames must use lowercase language tags"
        );
        let filename = path.file_name().and_then(|name| name.to_str()).unwrap();
        generated.push_str(&format!(
            "    ({language:?}, include_str!(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/locales/{filename}\"))),\n"
        ));
    }
    generated.push_str("];\n");

    let output = std::env::var_os("OUT_DIR").expect("OUT_DIR");
    fs::write(Path::new(&output).join("locales.rs"), generated).expect("write locale index");
}
