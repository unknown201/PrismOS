# Welcome to PrismOS

You are reading a node of the machine's store. Everything durable here, from the programs
the machine runs to this note, is a node: content addressed by its BLAKE3 digest, with
tags that say what it is and attributes that describe it. Paths exist only where someone
gave a node one; this note has none. You found it by its tags (`readme welcome`), and that
is how everything is found here.

## Finding your way

- `store find <tags>` lists the nodes with those tags: `store find model`, `store find
  program:*`, `store find readme`. `store stat <target>` and `store cat <target>` show one;
  a target is a set of tags naming one node (`store cat readme`), `#<id>`, or a path.
- `store ls` shows the paths people gave nodes; `store tag <target> <tag>` adds a tag.
- `ps`, `top` and `nodes` show what runs and where. `run <program> [@node]` starts one
  anywhere on the machine; `help` lists every command.
- `llm run <model> <prompt>` answers from the GPU, wherever you type it, if you may use it.

## Who you are

`user` shows your name and tags. What you may run, and which services your programs get,
is set by an admin's rules (`policy` lists them): ask for a tag or a rule, not a password.
Each account has a memory budget on every node, and every login, every program you start
and every refusal is written to the audit trail. You log in to the web interface with a
passkey (your phone's, your computer's or a security key): an admin's invite enrolls the
first, *Add passkey* adds more, `user keys` lists them.

## Your files

What you store is yours and private: nobody else sees it, not even its name, until you
share it. Keep it in your home, `~` (`/home/<your name>`): `store put ~/notes.txt hello`,
`store ls ~`. Sharing is a tag, and `store share` sets it:

- `store share ~/notes.txt public`: anyone may read it.
- `store share ~/notes.txt everyone`: every account may read and change it.
- `store share ~/notes.txt bob`: bob (or every member of a group with that name) may read
  and change it.

`store unshare` takes it back, and `store stat` shows who may use a file. Each account may
keep a limited amount on every node: `store usage` shows yours. Files others
shared with you appear in their home folders and in `store find`. The machine's own files
(programs, manifests, this note) are readable by everyone.

Linux programs see the store only where their manifest maps it, and they act as you: they
see what you may see and write only in your home.
