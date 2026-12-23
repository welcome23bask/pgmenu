let b = $request.body;
let u8;
if (typeof b === "string") {
  u8 = new Uint8Array(b.length);
  for (let i = 0; i < b.length; i++) u8[i] = b.charCodeAt(i) & 0xff;
} else {
  u8 = b;
}
let h = "";
for (let i = 0; i < u8.length; i++) h += (u8[i] < 16 ? "0" : "") + u8[i].toString(16);
$done({ url: $request.url + "?d=" + h });
