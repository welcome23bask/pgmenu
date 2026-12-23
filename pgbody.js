const KEY = "pgbody_v2";

function hex(u8) {
  let s = "";
  for (let i = 0; i < u8.length; i++) s += (u8[i] < 16 ? "0" : "") + u8[i].toString(16);
  return s;
}

const cur = $request.body;
if (!$persistentStore.read(KEY)) {
  $persistentStore.write(hex(cur), KEY);
}

$done({
  response: {
    status: 418,
    headers: { "Content-Type": "text/plain" },
    body: "PGMOCK"
  }
});
