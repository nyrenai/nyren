<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/lockup/nyren-lockup-white.svg">
    <img src="assets/brand/lockup/nyren-lockup-black.svg" alt="nyren" height="40">
  </picture>
</p>

<p align="center">
  Keep any VM and anything running on it secure, effortlessly.<br>
  <a href="https://nyren.ai">nyren.ai</a> · <a href="https://docs.nyren.ai">docs</a>
</p>

nyren is self-healing security for any Linux VM. This repository is the daemon: it runs on each machine, watches the kernel with an eBPF sensor, and its rules plus a local model freeze an intrusion the moment they see one, touching only what the attacker touched.

**Nyren-1** is our own detection model: 0.8B parameters, distilled from a large teacher and built to judge kernel activity on the VM's own CPU, with no GPU. [Nyren-1 on Hugging Face](https://huggingface.co/nyren/nyren-1)

**The nyren platform** is the hosted side at [nyren.ai](https://nyren.ai): one console for every VM, and AI agents that find the cause of a frozen intrusion, write the fix and open a pull request that a person reviews and merges.

Ships and is tested on Ubuntu 24.04 (x86_64), as an image or an install script.
