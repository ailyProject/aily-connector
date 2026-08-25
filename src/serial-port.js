'use strict';

function createSerialPort(options) {
  const { SerialPort } = require('serialport');
  return new SerialPort({ ...options, autoOpen: options.autoOpen === true });
}

async function listSerialPorts() {
  const { SerialPort } = require('serialport');
  const ports = await SerialPort.list();
  return ports.map(port => ({
    path: String(port.path || ''),
    name: String(port.friendlyName || port.manufacturer || port.path || ''),
    manufacturer: port.manufacturer || undefined,
    serialNumber: port.serialNumber || undefined,
    vendorId: port.vendorId || undefined,
    productId: port.productId || undefined,
    pnpId: port.pnpId || undefined,
  }));
}

module.exports = { createSerialPort, listSerialPorts };
