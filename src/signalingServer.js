// src/signalingServer.js
import https from "https";
import fs from "fs";
import { WebSocketServer } from "ws";

// Certificados (pueden ser self-signed)
const server = https.createServer({
  cert: fs.readFileSync("./certs/server.crt"),
  key: fs.readFileSync("./certs/server.key")
});

const wss = new WebSocketServer({ server });

wss.on("connection", (ws) => {
  console.log("🔐 Cliente conectado por WSS");

  ws.on("message", (message) => {
    // reenviar señalización a otros clientes
    wss.clients.forEach(client => {
      if (client !== ws && client.readyState === 1) {
        client.send(message.toString());
      }
    });
  });
});

server.listen(8443, () => {
  console.log("🛡️ Servidor WSS activo en puerto 8443");
});
