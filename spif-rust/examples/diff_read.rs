//! Differential helper: reads each file path on stdin with the non-strict reader,
//! prints "<path>\tOK|ERR|PANIC". Used to compare against the Python reader.
use spif_rust::SPIFReader;
use std::io::BufRead;
use std::panic;
fn main() {
    panic::set_hook(Box::new(|_| {}));
    let reader = SPIFReader::new();
    for line in std::io::stdin().lock().lines() {
        let p = line.unwrap();
        let data = std::fs::read(&p).unwrap();
        let r = panic::catch_unwind(|| reader.read(&data).map(|_| ()).map_err(|e| e.to_string()));
        match r { Ok(Ok(())) => println!("{}\tOK\t", p), Ok(Err(e)) => println!("{}\tERR\t{}", p, e.replace('\n', " ")), Err(_) => println!("{}\tPANIC\t", p) }
    }
}
