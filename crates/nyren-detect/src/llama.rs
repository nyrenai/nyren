//! A GGUF model through llama.cpp: label-token logits for the verdict, greedy text for summaries.

use std::num::NonZeroU32;

use llama_cpp_2::context::LlamaContext;
use llama_cpp_2::context::params::LlamaContextParams;
use llama_cpp_2::llama_backend::LlamaBackend;
use llama_cpp_2::llama_batch::LlamaBatch;
use llama_cpp_2::model::params::LlamaModelParams;
use llama_cpp_2::model::{LlamaChatMessage, LlamaChatTemplate, LlamaModel};
use llama_cpp_2::sampling::LlamaSampler;
use llama_cpp_2::token::LlamaToken;
use llama_cpp_2::{LogOptions, send_logs_to_tracing};

use crate::judge::{Error, Judge, JudgeConfig, sentence_end, trim_summary};

pub struct LlamaJudge {
    model: &'static LlamaModel,
    ctx: LlamaContext<'static>,
    template: Option<LlamaChatTemplate>,
    malicious: Vec<LlamaToken>,
    benign: Vec<LlamaToken>,
    cfg: JudgeConfig,
    name: String,
}

impl LlamaJudge {
    /// Loads the model once; it lives for the rest of the process.
    pub fn load(cfg: JudgeConfig) -> Result<Self, Error> {
        // llama.cpp is chatty: one model load prints ~2,500 INFO lines (tensor table, control
        // tokens, timings) straight to stderr, burying nyrend's own startup lines in the journal.
        // Route all of its logs through `tracing` instead, so the daemon's WARN-level subscriber
        // keeps only llama warnings and errors; the one-line load summary the caller prints is what
        // an operator sees. Process-global and set once per daemon (one judge is loaded).
        send_logs_to_tracing(LogOptions::default().with_logs_enabled(true));
        let backend: &'static LlamaBackend = Box::leak(Box::new(LlamaBackend::init()?));
        let model: &'static LlamaModel = Box::leak(Box::new(LlamaModel::load_from_file(
            backend,
            &cfg.model_path,
            &LlamaModelParams::default(),
        )?));
        let threads = cfg
            .threads
            .unwrap_or_else(|| std::thread::available_parallelism().map_or(4, |n| n.get() as i32));
        let ctx = model.new_context(
            backend,
            LlamaContextParams::default()
                .with_n_ctx(NonZeroU32::new(cfg.n_ctx))
                .with_n_batch(cfg.n_ctx)
                .with_n_threads(threads)
                .with_n_threads_batch(threads),
        )?;
        let malicious = first_tokens(model, "malicious");
        let benign = first_tokens(model, "benign");
        if malicious.is_empty() || benign.is_empty() || malicious.iter().any(|t| benign.contains(t))
        {
            return Err("label words do not have distinct first tokens".into());
        }
        let name = cfg
            .model_path
            .file_name()
            .map_or("model".into(), |n| n.to_string_lossy().into_owned());
        Ok(LlamaJudge {
            model,
            ctx,
            template: model.chat_template(None).ok(),
            malicious,
            benign,
            cfg,
            name,
        })
    }

    fn chat(&self, user: &str) -> String {
        let applied = self.template.as_ref().and_then(|t| {
            let msg = LlamaChatMessage::new("user".into(), user.into()).ok()?;
            self.model.apply_chat_template(t, &[msg], true).ok()
        });
        let mut s = applied.unwrap_or_else(|| {
            format!("<|im_start|>user\n{user}<|im_end|>\n<|im_start|>assistant\n")
        });
        if s.trim_end().ends_with("<think>") {
            s.push_str("\n</think>\n\n");
        }
        s
    }

    /// Evaluates the prompt; returns the batch index of the last logits row and the position after it.
    fn prefill(&mut self, prompt: &str) -> Result<(i32, usize), Error> {
        let text = self.chat(prompt);
        let tokens = self.model.vocab().tokenize(text.as_bytes(), true, true);
        let max = self.cfg.n_ctx as usize - self.cfg.summary_tokens - 1;
        let tokens = &tokens[tokens.len().saturating_sub(max)..];
        self.ctx.clear_kv_cache();
        let mut batch = LlamaBatch::new(tokens.len(), 1);
        let last = tokens.len() - 1;
        for (i, t) in tokens.iter().enumerate() {
            batch.add(*t, i as i32, &[0], i == last)?;
        }
        self.ctx.decode(&mut batch)?;
        Ok((batch.n_tokens() - 1, tokens.len()))
    }
}

/// First tokens of the word with and without a leading space or capital.
fn first_tokens(model: &LlamaModel, word: &str) -> Vec<LlamaToken> {
    let cap = word[..1].to_uppercase() + &word[1..];
    let mut out: Vec<LlamaToken> = [
        word.to_string(),
        cap.clone(),
        format!(" {word}"),
        format!(" {cap}"),
    ]
    .iter()
    .filter_map(|w| {
        model
            .vocab()
            .tokenize(w.as_bytes(), false, false)
            .first()
            .copied()
    })
    .collect();
    out.sort_by_key(|t| t.0);
    out.dedup();
    out
}

fn logsumexp(xs: impl Iterator<Item = f32>) -> f64 {
    let xs: Vec<f64> = xs.map(f64::from).collect();
    let m = xs.iter().cloned().fold(f64::NEG_INFINITY, f64::max);
    m + xs.iter().map(|x| (x - m).exp()).sum::<f64>().ln()
}

impl Judge for LlamaJudge {
    fn name(&self) -> &str {
        &self.name
    }

    fn threshold(&self) -> f64 {
        self.cfg.threshold
    }

    fn score(&mut self, prompt: &str) -> Result<f64, Error> {
        let (row, _) = self.prefill(prompt)?;
        let logits = self.ctx.get_logits_ith(row);
        let m = logsumexp(self.malicious.iter().map(|t| logits[t.0 as usize]));
        let b = logsumexp(self.benign.iter().map(|t| logits[t.0 as usize]));
        Ok(1.0 / (1.0 + (b - m).exp()))
    }

    fn choose(&mut self, prompt: &str, options: &[&str]) -> Result<usize, Error> {
        let toks: Vec<Vec<LlamaToken>> = options
            .iter()
            .map(|o| first_tokens(self.model, o))
            .collect();
        let (row, _) = self.prefill(prompt)?;
        let logits = self.ctx.get_logits_ith(row);
        let mut best = (0, f64::NEG_INFINITY);
        for (i, ts) in toks.iter().enumerate() {
            let own = ts.iter().filter(|t| {
                toks.iter()
                    .enumerate()
                    .all(|(j, o)| j == i || !o.contains(t))
            });
            let s = logsumexp(own.map(|t| logits[t.0 as usize]));
            if s > best.1 {
                best = (i, s);
            }
        }
        Ok(best.0)
    }

    fn summarize(&mut self, prompt: &str) -> Result<String, Error> {
        let (mut row, mut pos) = self.prefill(prompt)?;
        let mut sampler = LlamaSampler::greedy();
        let mut out = Vec::new();
        let mut batch = LlamaBatch::new(1, 1);
        for _ in 0..self.cfg.summary_tokens {
            let tok = sampler.sample(&self.ctx, row);
            sampler.accept(tok);
            if self.model.vocab().is_eog(tok) {
                return Ok(String::from_utf8_lossy(&out).trim().to_string());
            }
            let piece = self.model.vocab().token_to_piece(tok, false, None);
            if piece.contains(&b'\n') && !out.iter().all(u8::is_ascii_whitespace) {
                out.extend(piece.split(|b| *b == b'\n').next().unwrap_or_default());
                return Ok(String::from_utf8_lossy(&out).trim().to_string());
            }
            out.extend(piece);
            let text = String::from_utf8_lossy(&out);
            if let Some(end) = sentence_end(text.trim_start()) {
                return Ok(text.trim_start()[..end].to_string());
            }
            batch.clear();
            batch.add(tok, pos as i32, &[0], true)?;
            self.ctx.decode(&mut batch)?;
            row = 0;
            pos += 1;
        }
        Ok(trim_summary(&String::from_utf8_lossy(&out)))
    }
}
