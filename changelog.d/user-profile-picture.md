* **control:** Keep the user's profile picture that control sends: `UserProfile::profile_pic_url`,
  the `Tailscale-User-Profile-Pic` header of Serve, and the status JSON. A picture URL with a `&`,
  or one that is not a valid URL, no longer makes the whole netmap fail to decode. **Breaking:**
  `UserProfile` has the new field `profile_pic_url`, and the wire types `Login`, `User` and
  `UserProfile` hold the picture as text.
