let () =
  if Argon2.show_kind `Lower Argon2.ID <> "argon2id" then
    failwith "unexpected Argon2 variant name"
