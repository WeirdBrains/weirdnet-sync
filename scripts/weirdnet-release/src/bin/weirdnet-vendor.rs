fn main() {
    std::process::exit(weirdnet_release::vendor::main(std::env::args().skip(1).collect()));
}
