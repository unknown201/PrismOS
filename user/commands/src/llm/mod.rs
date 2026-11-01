//! The `llm` program's building blocks (stage G5): the GPU client protocol, a streaming
//! HTTP client, the GGUF model format and the llama tokenizer. The forward pass joins
//! them as the stage goes on.

pub mod cas;
pub mod fsio;
pub mod gguf;
pub mod gpu;
pub mod http;
pub mod tokenizer;
pub mod model;
