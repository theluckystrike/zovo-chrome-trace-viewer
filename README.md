# Chrome Trace & Perf Viewer for VS Code

Inspect `.trace.json`, `.chrome-trace`, `.ftime-trace` and `.perfetto.json` performance traces locally with zero network calls. Runs 100% offline in Cursor, Windsurf, VSCodium, Trae, and VS Code.

Chromium DevTools traces, Clang `-ftime-trace` compiler profiles, PyTorch Profiler exports and `go tool trace` dumps serialize thousands of `traceEvents` spans, process/thread metadata and memory counters into dense JSON files. This extension parses Chrome Trace Event Format files statically in plain JavaScript without launching a browser UI or uploading proprietary build or runtime traces to a web viewer.

![Chrome Trace & Perf Viewer showing hot spans, thread timings, counters and findings](https://github.com/theluckystrike/zovo-chrome-trace-viewer/raw/HEAD/images/screenshot.png)

## What it opens

- Chromium, Node.js and V8 performance traces (`*.trace.json`, `*.chrome-trace`).
- Clang `-ftime-trace` C/C++ compiler build profiles (`*.ftime-trace`, `*.trace.json`).
- Perfetto JSON, PyTorch Profiler and Go trace exports (`*.perfetto.json`, `*.trace.json`).

## The free part

- Summary bar shows trace dialect, total wall window, event count, hot spans, counters and findings.
- Main table lists every parsed span, paired `B`/`E` duration, async span and counter with thread/process label, duration and risk status.
- Hot Spans view isolates long main-thread frames, slow template instantiations and heavy categories.
- Counters & Metadata view shows memory/RSS counter samples, process names and thread labels.
- Findings view flags long spans above 50ms and 200ms, dominant slow categories, counter spikes, unpaired `B`/`E` duration events and secret tokens or credentials inside event `args`.

## The Pro tools, with 1 free try

Pro adds the audit, diff and export steps. Generate a Markdown performance and security audit for one trace file or a folder, compare two `.trace.json` or `.ftime-trace` captures in Markdown, or export Markdown and CSV span and counter inventories locally. Your first try of each Pro tool is free. Zovo Pro is USD 19 once, and the team licence is USD 59.

## Why not plain text

Raw Chrome Trace JSON files frequently exceed hundreds of kilobytes on a single line and embed internal file paths, query strings or debug arguments. Opening them in a local table viewer surfaces slow spans, counter jumps and leaked secrets immediately without uploading traces to a hosted web app.

## More tools by Zovo

See full docs and install options at [vscode.zovo.one/extensions/zovo-chrome-trace-viewer/](https://vscode.zovo.one/extensions/zovo-chrome-trace-viewer/), browse Open VSX builds at [vscode.zovo.one/open-vsx/](https://vscode.zovo.one/open-vsx/), check team licensing at [vscode.zovo.one/enterprise/](https://vscode.zovo.one/enterprise/), or view [Zovo Pro](https://vscode.zovo.one/pro/).

## Related Offline Zovo Tools

- [JS CPU & Heap Profile Viewer](https://open-vsx.org/extension/zovo/zovo-js-cpuprofile-viewer)
- [Go pprof & Benchmark Viewer](https://open-vsx.org/extension/zovo/zovo-go-pprof-bench-viewer)
- [Flame Graph Viewer](https://open-vsx.org/extension/zovo/zovo-flame-graph)
