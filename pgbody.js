function hex(u8) {
  let s = "";
  for (let i = 0; i < u8.length; i++) {
    s += (u8[i] < 16 ? "0" : "") + u8[i].toString(16);
  }
  return s;
}
const b = $request.body;
console.log("PGBODY len=" + b.length + " hex=" + hex(b));
$done({});
