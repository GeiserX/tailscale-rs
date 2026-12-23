* **runtime:** A Serve port that stays in the config keeps working when the config is set again. The
  new listener could start before the old one was closed, and then the port had none.
