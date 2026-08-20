/* ---------- interactive filesystem explorer (the hero) ---------- */

const FS = {
  "/": {
    type: "dir",
    children: {
      "lightning": {
        type: "dir", machine: true,
        children: {
          "specs": { type: "file", content: [
            '{', '  "name": "lightning",', '  "cores": 4,', '  "mem": 16767152128,',
            '  "disk": 395184570368,', '  "os": "linux/amd64",', '  "gpu": ["A100"]', '}'
          ].join("\n") },
          "load": { type: "file", content: '{ "cpu_percent": 12.4, "mem_used": 2616000000, "at": "now" }' },
          "gpu": { type: "dir", children: {
            "0": { type: "dir", children: {
              "ctl": { type: "file", content: "free\n" }
            }}
          }},
          "run": { type: "dir", children: {
            "new": { type: "file", content: "(write a spec, read back the job id)" }
          }},
          "who": { type: "file", content: "name=lightning\nuser=rishabhkharyal4\npubkey=olr61Bks+zso…" }
        }
      },
      "rishabh@desktop-5sm9v72": {
        type: "dir", machine: true,
        children: {
          "specs": { type: "file", content: '{ "name": "rishabh@desktop-5sm9v72", "cores": 16, "os": "windows/amd64" }' },
          "ws": { type: "file", content: "(this machine is online right now)" }
        }
      },
      "team": {
        type: "dir",
        children: {
          "ctl": { type: "file", content: "policy: open\nowners: rishabh@desktop-5sm9v72" },
          "members": { type: "file", content: "rishabh@desktop-5sm9v72\nlightning\n" },
          "run": { type: "dir", children: { "new": { type: "file", content: "(write a spec, read back the job id)" } } }
        }
      },
      "ws": {
        type: "dir",
        children: {
          "train.py": { type: "file", content: "# your code\n# it follows jobs wherever they run" },
          "model.json": { type: "file", content: '{ "w": 2.0090, "b": 0.8613, "losses": [29.7, 0.67, 0.42, 0.32, 0.28] }' },
          "report.txt": { type: "file", content: "trained on linux: y = 2.0090x + 0.8613, final loss 0.2616\n" }
        }
      }
    }
  }
};

const treeEl = document.getElementById("exp-tree");
const fileEl = document.getElementById("exp-file");
const contentEl = document.getElementById("exp-content");

function contentHTML(content) {
  let s = content;
  s = s.replace(/("[^"]*")(\s*:)?/g, (m, str, colon) =>
    '<span class="key">' + str + "</span>" + (colon || ""));
  s = s.replace(/(\s)(\d+\.?\d*(?:e[+-]?\d+)?)(\s|,|\n|$)/g,
    (m, pre, num, post) => pre + '<span class="num">' + num + "</span>" + post);
  return s;
}

function renderRow(entries, depth) {
  const wrap = document.createElement("div");
  Object.keys(entries).forEach((name) => {
    const node = entries[name];
    const isDir = node.type === "dir";
    const row = document.createElement("div");
    row.className = "exp-row" + (node.machine ? " machine" : "");
    row.innerHTML = '<span class="tick">' + (isDir ? "▸" : "·") + "</span>" +
      '<span class="' + (isDir ? "dir" : "file") + '">' + escapeHtml(name) + "</span>";
    wrap.appendChild(row);
    if (isDir) {
      const kids = document.createElement("div");
      kids.className = "exp-children";
      kids.style.display = "none";
      kids.appendChild(renderRow(node.children, depth + 1));
      wrap.appendChild(kids);
      row.addEventListener("click", (e) => {
        e.stopPropagation();
        const open = kids.style.display !== "none";
        kids.style.display = open ? "none" : "block";
        row.querySelector(".tick").textContent = open ? "▸" : "▾";
        row.classList.toggle("open", !open);
      });
    } else {
      row.addEventListener("click", (e) => {
        e.stopPropagation();
        fileEl.textContent = "/" + name;
        contentEl.innerHTML = contentHTML(node.content);
      });
    }
  });
  return wrap;
}

treeEl.appendChild(renderRow(FS["/"].children, 0));

// open lightning by default so the hero shows a machine
const firstMachine = treeEl.querySelector(".exp-row.machine");
if (firstMachine) firstMachine.click();

/* ---------- scroll reveal ---------- */
const observer = new IntersectionObserver((entries) => {
  entries.forEach((e) => {
    if (e.isIntersecting) {
      e.target.classList.add("visible");
      observer.unobserve(e.target);
    }
  });
}, { threshold: 0.1 });

document.querySelectorAll(".section-head, .mapping, .feat, .arch, .tree, .hero-cmd, .start-grid, .final, .idea-line, .sec-item, .sg-right, .sg-left")
  .forEach((el) => {
    el.classList.add("reveal");
    observer.observe(el);
  });

/* ---------- typed terminal session ---------- */
const session = [
  { t: "cmd", v: "ls /\n" },
  { t: "out", v: "lightning/  rishabh@desktop-5sm9v72/  team/  ws/\n\n" },
  { t: "cmd", v: "cd /lightning\n" },
  { t: "cmd", v: "cat specs\n" },
  { t: "out", v: "{\n  \"name\": \"lightning\",\n  \"cores\": 4,\n  \"mem\": 16767152128,\n  \"disk\": 395184570368,\n  \"os\": \"linux/amd64\"\n}\n\n" },
  { t: "cmd", v: "cd /\nmkdir team\n" },
  { t: "cmd", v: "echo 'join lightning' > team/ctl\n" },
  { t: "cmd", v: "cd /ws\n" },
  { t: "cmd", v: "run cmd=python3 train.py cores=2\n" },
  { t: "out", v: "job 1\n" },
  { t: "out", v: "epoch 0: loss=29.6992 w=0.1676 b=0.0124\nepoch 40: loss=0.6731 w=1.9596 b=0.3558\nepoch 80: loss=0.4244 w=2.0123 b=0.5660\n" },
  { t: "out", v: "epoch 120: loss=0.3255 w=2.0117 b=0.7060\nepoch 160: loss=0.2811 w=2.0101 b=0.7998\n" },
  { t: "out", v: "saved model.json metrics.json report.txt\n[done 0]\n\n" },
  { t: "cmd", v: "cat report.txt\n" },
  { t: "out", v: "trained on linux: y = 2.0090x + 0.8613, final loss 0.2616\n\n" },
  { t: "cmd", v: "c9 ship ssh://user@ssh.lightning.ai\n" },
  { t: "out", v: "online as /lightning — one line brought a machine online\n" },
];

const typedEl = document.getElementById("typed").querySelector("code");
const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

function promptPrefix() {
  return '<span class="p">/ %</span> ';
}

function typeChunk(chunk, done) {
  if (reduceMotion) {
    typedEl.innerHTML += (chunk.t === "cmd" ? promptPrefix() + escapeHtml(chunk.v) : '<span class="dim">' + escapeHtml(chunk.v) + "</span>");
    done();
    return;
  }
  let i = 0;
  const speed = chunk.t === "cmd" ? 24 : 3;
  function step() {
    if (i <= chunk.v.length) {
      let html = chunk.t === "cmd"
        ? promptPrefix() + escapeHtml(chunk.v.slice(0, i)) + '<span class="cursor">▌</span>'
        : escapeHtml(chunk.v.slice(0, i));
      if (chunk.t === "out") html = '<span class="dim">' + html + "</span>";
      typedEl.innerHTML = html;
      i++;
      setTimeout(step, speed);
    } else {
      typedEl.innerHTML = (chunk.t === "cmd"
        ? promptPrefix() + escapeHtml(chunk.v)
        : '<span class="dim">' + escapeHtml(chunk.v) + "</span>");
      setTimeout(done, chunk.t === "cmd" ? 160 : 380);
    }
  }
  step();
}

function playSession(idx) {
  if (idx >= session.length) {
    typedEl.innerHTML += promptPrefix() + '<span class="cursor">▌</span>';
    return;
  }
  typeChunk(session[idx], () => playSession(idx + 1));
}

function escapeHtml(s) {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

const termObserver = new IntersectionObserver((entries) => {
  entries.forEach((e) => {
    if (e.isIntersecting) {
      playSession(0);
      termObserver.disconnect();
    }
  });
}, { threshold: 0.35 });

termObserver.observe(document.getElementById("session"));
