const KEY = "pgbody_v1";

function hex(u8) {
  let s = "";
  for (let i = 0; i < u8.length; i++) s += (u8[i] < 16 ? "0" : "") + u8[i].toString(16);
  return s;
}

function unhex(h) {
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.substr(i * 2, 2), 16);
  return out;
}

const cur = $request.body;
const saved = $persistentStore.read(KEY);

if (!saved) {
  $persistentStore.write(hex(cur), KEY);
  $done({ url: $request.url + "?d=" + hex(cur) });
} else {
  $done({ body: unhex(saved) });
}
