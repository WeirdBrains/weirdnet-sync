fn main() {
    std::process::exit(weirdnet_release::cli::main(std::env::args().skip(1).collect()));
}
