use std::collections::HashMap;
use crate::util::{helper as assist, Thing};

pub struct Service {
    names: HashMap<String, u32>,
}

pub trait Runner {
    fn run(&self, input: &str) -> usize;
}

impl Service {
    pub fn new() -> Self {
        Service { names: HashMap::new() }
    }

    pub fn lookup(&self, key: &str) -> Option<u32> {
        self.names.get(key).copied()
    }
}

impl Runner for Service {
    fn run(&self, input: &str) -> usize {
        assist(input);
        Thing::build().len() + input.len()
    }
}

pub fn entry() {
    let svc = Service::new();
    svc.lookup("a");
    svc.run("b");
}

#[test]
fn entry_smoke() {
    entry();
}

#[tokio::test]
async fn entry_async_smoke() {
    entry();
}
