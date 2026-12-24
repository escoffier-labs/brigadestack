//! `brigade completions <shell>` — static shell completion generator from the clap tree.
//!
//! Zero extra crate dependencies: walks [`crate::Cli::command()`] once and embeds
//! the static subcommand tree in the emitted bash, zsh, or fish script, matching
//! `src/brigade/completions.py`.

use std::collections::{BTreeMap, BTreeSet};

use clap::{Args, Command as ClapCommand, CommandFactory, ValueEnum};

use crate::{Cli, CommandOutcome};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Shell {
    Bash,
    Zsh,
    Fish,
}

#[derive(Debug, Args)]
pub struct CompletionsArgs {
    /// Shell to generate completions for.
    #[arg(value_enum)]
    pub shell: Shell,
}

/// Map each command path (`"brigade"`, `"brigade work"`, ...) to its sorted subcommands.
pub fn command_tree() -> BTreeMap<String, Vec<String>> {
    let mut tree = BTreeMap::new();
    let root = Cli::command();
    walk(&root, &["brigade"], &mut tree);
    tree
}

fn walk(cmd: &ClapCommand, prefix: &[&str], tree: &mut BTreeMap<String, Vec<String>>) {
    let mut children = BTreeSet::new();
    for sub in cmd.get_subcommands() {
        if sub.is_hide_set() {
            continue;
        }
        let name = sub.get_name();
        if name == "help" {
            continue;
        }
        children.insert(name.to_string());
        let mut next_prefix = prefix.to_vec();
        next_prefix.push(name);
        walk(sub, &next_prefix, tree);
    }
    if !children.is_empty() {
        tree.insert(prefix.join(" "), children.into_iter().collect());
    }
}

pub fn render_bash(tree: &BTreeMap<String, Vec<String>>) -> String {
    let mut entries = String::new();
    for (idx, (path, children)) in tree.iter().enumerate() {
        if idx > 0 {
            entries.push('\n');
        }
        entries.push_str("  [\"");
        entries.push_str(path);
        entries.push_str("\"]=\"");
        entries.push_str(&children.join(" "));
        entries.push('"');
    }
    format!(
        "# brigade bash completion. Source this file (e.g. from ~/.bashrc):\n\
#   source <(brigade completions bash)\n\
declare -A _BRIGADE_TREE=(\n\
{entries}\n\
)\n\
_brigade_complete() {{\n\
  local cur path i w\n\
  COMPREPLY=()\n\
  cur=\"${{COMP_WORDS[COMP_CWORD]}}\"\n\
  path=\"brigade\"\n\
  for (( i=1; i < COMP_CWORD; i++ )); do\n\
    w=\"${{COMP_WORDS[i]}}\"\n\
    case \"$w\" in -*) continue ;; esac\n\
    path=\"$path $w\"\n\
  done\n\
  COMPREPLY=( $(compgen -W \"${{_BRIGADE_TREE[$path]:-}}\" -- \"$cur\") )\n\
}}\n\
complete -F _brigade_complete brigade"
    )
}

pub fn render_zsh(tree: &BTreeMap<String, Vec<String>>) -> String {
    format!(
        "# brigade zsh completion. Source this file (e.g. from ~/.zshrc):\n\
#   source <(brigade completions zsh)\n\
autoload -Uz bashcompinit 2>/dev/null && bashcompinit 2>/dev/null\n\
{}",
        render_bash(tree)
    )
}

pub fn render_fish(tree: &BTreeMap<String, Vec<String>>) -> String {
    let mut lines = vec![
        "# brigade fish completion. Save to ~/.config/fish/completions/brigade.fish:".to_string(),
        "#   brigade completions fish > ~/.config/fish/completions/brigade.fish".to_string(),
    ];
    if let Some(top) = tree.get("brigade") {
        lines.push(format!(
            "complete -c brigade -f -n __fish_use_subcommand -a '{}'",
            top.join(" ")
        ));
        for command in top {
            if let Some(children) = tree.get(&format!("brigade {command}")) {
                lines.push(format!(
                    "complete -c brigade -f -n '__fish_seen_subcommand_from {command}' -a '{}'",
                    children.join(" ")
                ));
            }
        }
    }
    lines.join("\n")
}

pub fn dispatch(args: &CompletionsArgs) -> CommandOutcome {
    let tree = command_tree();
    let script = match args.shell {
        Shell::Bash => render_bash(&tree),
        Shell::Zsh => render_zsh(&tree),
        Shell::Fish => render_fish(&tree),
    };
    CommandOutcome::ok(script)
}
