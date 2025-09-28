// helpers/momo.js
const crypto = require("crypto");

// Ký request /v2/gateway/api/create
function signCreateRequest({
  accessKey,
  secretKey,
  amount,
  orderId,
  orderInfo,
  redirectUrl,
  ipnUrl,
  partnerCode,
  requestId,
  requestType,
  extraData = "",
}) {
  const raw =
    `accessKey=${accessKey}` +
    `&amount=${amount}` +
    `&extraData=${extraData}` +
    `&ipnUrl=${ipnUrl}` +
    `&orderId=${orderId}` +
    `&orderInfo=${orderInfo}` +
    `&partnerCode=${partnerCode}` +
    `&redirectUrl=${redirectUrl}` +
    `&requestId=${requestId}` +
    `&requestType=${requestType}`;
  return crypto.createHmac("sha256", secretKey).update(raw).digest("hex");
}

// Xác thực chữ ký IPN
function verifyIpnSignature({ secretKey, data }) {
  const {
    accessKey,
    amount,
    extraData,
    message,
    orderId,
    orderInfo,
    orderType,
    partnerCode,
    payType,
    requestId,
    responseTime,
    resultCode,
    transId,
    signature,
  } = data;

  const raw =
    `accessKey=${accessKey}` +
    `&amount=${amount}` +
    `&extraData=${extraData}` +
    `&message=${message}` +
    `&orderId=${orderId}` +
    `&orderInfo=${orderInfo}` +
    `&orderType=${orderType}` +
    `&partnerCode=${partnerCode}` +
    `&payType=${payType}` +
    `&requestId=${requestId}` +
    `&responseTime=${responseTime}` +
    `&resultCode=${resultCode}` +
    `&transId=${transId}`;

  const expected = crypto
    .createHmac("sha256", secretKey)
    .update(raw)
    .digest("hex");
  return expected === signature;
}

module.exports = { signCreateRequest, verifyIpnSignature };
