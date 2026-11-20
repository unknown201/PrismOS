#![no_std]
#![no_main]

extern crate alloc;

use prism_commands::Console;

prism_rt::entry!(main);

const HELP_TEXT: &str = "commands (each one is a package and runs as its own process):\r\n\
  help            this text\r\n\
  echo <text>     print text\r\n\
  uptime          seconds since boot\r\n\
  caps            this process's capabilities\r\n\
  net             link, MAC and IPv4 address (net networks: VLANs)\r\n\
  nodes           cluster members, round trip, load and features\r\n\
  ping <node|ip>  measured round trip to a node\r\n\
  hostname <name> rename this node\r\n\
  services        cluster service names\r\n\
  say <node> <text>  print on another node's console\r\n\
  run <prog> [args] [@node]  start a program (manifest-placed; @node pins it)\r\n\
  ps [-n]         workloads and processes (-n: with their nodes)\r\n\
  stop <workload> stop a workload the machine keeps running\r\n\
  move <workload|node:pid> [node]  move it live to another node\r\n\
  kill <node:pid> end a process anywhere\r\n\
  where <node:pid>  why a process is where it is, and its moves\r\n\
  top             node load and processes by CPU time\r\n\
  explain <prog> [@node]  dry-run placement\r\n\
  feature add|del <tag>  advertise a node feature (e.g. gpu)\r\n\
  pkg list|install <n|group>|apply <file>|update [@all]|remove <n>|rollback <n>|repo <ip>|info|kernel  packages\r\n\
  svc list|reboot|start <service>  supervised services; reboot; start linuxd, sharefsd, gpud or detectd\r\n\
  route list|add|remove  gateway routes (admin only)\r\n\
  web  where the web interface is; people log in there with passkeys\r\n\
  cluster [setup|name <name>|local|slots|unslot <n>]  name, certificate, setup code, passkey key slots\r\n\
  user [list|add|invite|keys|tag|join|limit|del|kick|sessions|audit]  accounts (changes: admins); invites enroll passkeys\r\n\
  policy [allow|deny <verb> <what> to <who> | rm <n>]  who may run which program and use which service\r\n\
  store cat readme  the welcome note (a store target may be tags naming one node)\r\n\
  store ls|find|stat|cat|tail|put|tag|attr|alias|mv|rm|history|verify|info  the machine's store: nodes, tags, aliases\r\n\
  store share <file> public|everyone|<name>  share a file; `store ls ~` lists your home\r\n\
files in the store (whole paths: /etc/x, ~/notes; or tags naming one node):\r\n\
  ls [path]  cat <f>  rm <f>  mkdir [-p] <p>  mv <a> <b>  cp <a> <b>  touch <f>  stat <f>\r\n\
  find [tags]     nodes by tags (key:*, -tag)\r\n\
  head|tail [-n N] <f>   wc [-l|-w|-c] <f>   hexdump [-s off] [-n len] <f>\r\n\
  grep [-i -n -v -c -l -F -r] <pattern> <f|folder>  pattern: text, or . * ^ $\r\n\
  du [-s] [path]  df  date  sleep <s>\r\n\
  gpu [info]|rd <off>|wr <off> <val>|bios|fw|boot|chan|run  the node's GPU (gpud); boot GSP-RM, chan = compute channel, run = kernels\r\n\
  gpu render rt|tri [<w> <h> [<param>]] [<name>]  ray trace or rasterise on the GPU into /www/<name>.bmp (nginx: /data/<name>.bmp)\r\n\
  llm test|fetch <url>   a language model on the GPU (gpud client protocol; model streamed into VRAM)\r\n\
  detect check <model>   an object detection model (ONNX) on the GPU, timed and checked\r\n\
  clear           clear the screen\r\n\
  yield           give up the CPU once\r\n\
  fault           dereference a null pointer (the kernel kills this process)\r\n\
  panic           Rust panic in this process\r\n";

fn main(_arg: u64) {
    Console::new().write(HELP_TEXT);
}
