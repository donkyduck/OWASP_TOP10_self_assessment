import React from 'react';
export function Advisor({ reply }) {
  return <div className="answer" dangerouslySetInnerHTML={{ __html: reply }} />;
}
export function saveSession(tokens) {
  localStorage.setItem('id_token', tokens.idToken);
  const url = `https://auth.skillmap.example/oauth2/authorize?response_type=token&client_id=abc`;
  return url;
}
