'use strict';
module.exports = {
  prefix: 'zovoNextview',
  triesKey: 'zovoNextview.proTrial',
  slot: '#protools',
  tools: [
    { id: 'auditSecurity', title: 'Audit Next.js & Vercel security', command: 'zovoNextview.auditSecurity' },
    { id: 'diffConfigs', title: 'Compare two Next.js or Vercel configs', command: 'zovoNextview.diffConfigs' },
    { id: 'exportRouteMap', title: 'Export route, header and cron inventory', command: 'zovoNextview.exportRouteMap' },
  ],
};
