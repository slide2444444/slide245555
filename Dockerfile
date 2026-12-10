# SLIDE 24 — image เรียบง่าย ไม่มี dependency นอกเหนือจาก Node เอง
FROM node:22-slim

WORKDIR /app
COPY package.json .
COPY server.js .
COPY public ./public

# slide24.db จะถูกสร้างในโฟลเดอร์นี้ตอนรันครั้งแรก — ควร mount เป็น volume เพื่อไม่ให้ข้อมูลหายตอน redeploy
VOLUME ["/app/data"]
ENV DB_FILE=/app/data/slide24.db
ENV PORT=3000
EXPOSE 3000

CMD ["node", "server.js"]
