// DEMO FILE: Intentionally contains bill-shock risks for testing bill-shock-guard.
import { useEffect, useState } from "react";
import { collection, getDocs } from "firebase/firestore";
import { db } from "../lib/firebase";

export function Feed() {
  const [items, setItems] = useState<any[]>([]);

  // RISK 1 (CRITICAL): Missing dependency array -> infinite render & fetch loop
  useEffect(() => {
    fetch("/api/chat", {
      method: "POST",
      body: JSON.stringify({ messages: [{ role: "user", content: "hi" }] }),
    })
      .then((res) => res.json())
      .then((data) => setItems((prev) => [...prev, data]));
  });

  // RISK 2 (HIGH): Unbounded Firestore collection scan without limit()
  async function loadAllPosts() {
    const snap = await getDocs(collection(db, "posts"));
    setItems(snap.docs.map((d) => d.data()));
  }

  // RISK 3 (HIGH): Aggressive 1-second polling calling backend API
  useEffect(() => {
    const timer = setInterval(() => {
      fetch("/api/status");
    }, 1000);
    return () => clearInterval(timer);
  }, []);

  return <button onClick={loadAllPosts}>Load ({items.length})</button>;
}
