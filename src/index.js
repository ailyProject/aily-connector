'use strict';

const { CONNECTOR_CAPABILITIES, PROTOCOL_VERSION } = require('./protocol');
const { ConnectorSessionManager } = require('./session-manager');

module.exports = {
  CONNECTOR_CAPABILITIES,
  PROTOCOL_VERSION,
  ConnectorSessionManager,
};
