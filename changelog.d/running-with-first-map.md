* **runtime:** the device state changes to `Running` when the first network map has come, as Go's does,
  not when control accepts the registration. Until then it stays `Connecting`, so
  `Device::wait_until_running` with a time limit no longer succeeds while control sends no map.
* **tsnet:** with `TSNET_FORCE_LOGIN`, an HTTP error from control at the start no longer counts as the
  login. The login still comes when control answers.
