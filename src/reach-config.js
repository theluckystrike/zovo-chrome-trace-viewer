'use strict';
module.exports = {
  prefix: 'zovoChromeTrace',
  triesKey: 'zovoChromeTrace.proTrial',
  slot: '#protools',
  tools: [
    { id: 'auditChromeTrace', title: 'Audit Chrome trace', command: 'zovoChromeTrace.auditChromeTrace' },
    { id: 'diffChromeTrace', title: 'Compare two Chrome traces', command: 'zovoChromeTrace.diffChromeTrace' },
    { id: 'exportChromeTraceInventory', title: 'Export trace inventory', command: 'zovoChromeTrace.exportChromeTraceInventory' },
  ],
};
