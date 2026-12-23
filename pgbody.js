const b = $request.body;
$notification.post(
  "PG3D",
  "script ran",
  "type=" + (typeof b) + " len=" + (b ? b.length : -1)
);
$done({ body: "AAAAAAAA" });
