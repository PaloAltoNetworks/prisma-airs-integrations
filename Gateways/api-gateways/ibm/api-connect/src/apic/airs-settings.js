'use strict';
/*
 * airs-settings.js: the prisma-airs policy's settings, beside airs-apic.js. The names and meanings are the
 * DataPower integration's (airs-core.js SETTING_NAMES; ../datapower/README.md, Settings). A policy property of the same name, set where the policy is used,
 * wins over the value here; a blank property leaves this value. Edit this file before the policy is uploaded.
 */
module.exports = {
    prismaAirsEndpoint: 'service.api.aisecurity.paloaltonetworks.com',
    currentProfile: '',
    enforcementMode: 'enforce',
    failOpen: false,
    scanMessageRoles: 'user',
    maxScanChars: 100000,
    truncationFailClosed: true,
    applyDlpMasking: false,
    mcpBatchLimit: 8,
    blockStatus: 'native',
    appName: 'Gateway',
    allowDocumentReferences: false
};
