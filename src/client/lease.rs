//! Client side of the maintenance lease. The server only allows deleting and replacing data for
//! the holder of the lease of a bucket.

use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::Duration;

use log::{error, info, warn};
use reqwest::blocking::{Client, RequestBuilder};
use reqwest::{Method, StatusCode};

use crate::shared::{Config, Error, Secrets, check_response};

/// Set by `with-lease`, so the commands it runs share its lease
pub const LEASE_ENV: &str = "MBACKUP_LEASE";
const LEASE_HEADER: &str = "X-Mbackup-Lease";
/// Must be well below the time the server keeps an unrenewed lease
const RENEW_INTERVAL: Duration = Duration::from_secs(20);

#[derive(Clone)]
struct Session {
    client: Client,
    url: String,
    user: String,
    password: String,
    token: String,
}

impl Session {
    fn request(&self, method: Method, suffix: &str) -> RequestBuilder {
        self.client
            .request(method, format!("{}{}", self.url, suffix))
            .basic_auth(&self.user, Some(&self.password))
            .header(LEASE_HEADER, &self.token)
    }
}

/// Renews the lease, or the freeze, until stopped
struct Renewer {
    stop: mpsc::Sender<()>,
    thread: JoinHandle<()>,
}

impl Renewer {
    fn start(session: Session, suffix: &'static str) -> Renewer {
        let (stop, stopped) = mpsc::channel();
        let thread = std::thread::spawn(move || {
            while stopped.recv_timeout(RENEW_INTERVAL) == Err(mpsc::RecvTimeoutError::Timeout) {
                match session.request(Method::PUT, suffix).send() {
                    Ok(r) if r.status() == StatusCode::OK => (),
                    Ok(r) => error!("Unable to renew the maintenance lease: {}", r.status()),
                    Err(e) => warn!("Unable to renew the maintenance lease: {e:?}"),
                }
            }
        });
        Renewer { stop, thread }
    }

    /// No further renewals are sent once this returns
    fn stop(self) {
        drop(self.stop);
        let _ = self.thread.join();
    }
}

pub struct Lease {
    session: Session,
    /// Only present if we acquired the lease, and hence must renew and release it
    renewer: Option<Renewer>,
}

impl Lease {
    /// Use the lease of a surrounding `with-lease` command, or take one
    pub fn obtain(config: &Config, secrets: &Secrets) -> Result<Lease, Error> {
        let mut session = Session {
            client: Client::builder().timeout(Duration::from_secs(60)).build()?,
            url: format!(
                "{}/maintenance/{}",
                config.server,
                hex::encode(secrets.bucket)
            ),
            user: config.user.clone(),
            password: config.password.clone(),
            token: std::env::var(LEASE_ENV).unwrap_or_default(),
        };
        if !session.token.is_empty() {
            return Ok(Lease {
                session,
                renewer: None,
            });
        }

        let res = session.request(Method::POST, "").send()?;
        session.token = match res.status() {
            StatusCode::OK => res.text()?,
            StatusCode::CONFLICT => {
                return Err(Error::Msg("Another client holds the maintenance lease"));
            }
            StatusCode::NOT_FOUND => {
                return Err(Error::Msg(
                    "The server does not support maintenance leases, please upgrade it",
                ));
            }
            code => return Err(Error::HttpStatus(code)),
        };

        let renewer = Some(Renewer::start(session.clone(), ""));
        Ok(Lease { session, renewer })
    }

    pub fn token(&self) -> &str {
        &self.session.token
    }

    /// Authorize a request which needs the lease
    pub fn apply(&self, request: RequestBuilder) -> RequestBuilder {
        request.header(LEASE_HEADER, &self.session.token)
    }

    /// Stop new roots from being stored until the returned value is dropped. Chunks can only be
    /// deleted meanwhile.
    pub fn freeze(&self) -> Result<Freeze<'_>, Error> {
        check_response(&mut || self.session.request(Method::POST, "/freeze").send()).map_err(
            |e| match e {
                Error::HttpStatus(StatusCode::CONFLICT) => Error::Msg("Another prune is running"),
                e => e,
            },
        )?;
        Ok(Freeze {
            lease: self,
            renewer: Some(Renewer::start(self.session.clone(), "/freeze")),
        })
    }

    /// Make earlier deletes effective on the server's disk
    pub fn cleanup(&self) -> Result<(), Error> {
        let res = check_response(&mut || {
            self.session
                .request(Method::POST, "/cleanup")
                .timeout(Duration::from_secs(60 * 60))
                .send()
        })?
        .text()?;
        let (orphans, busy) = res
            .split_once(' ')
            .ok_or(Error::Msg("Bad cleanup response"))?;
        info!("Server removed {orphans} orphaned files");
        if busy != "0" {
            warn!("The server was too busy to truncate its write ahead log, run prune again later");
        }
        Ok(())
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        let Some(renewer) = self.renewer.take() else {
            return;
        };
        renewer.stop();
        if let Err(e) = self.session.request(Method::DELETE, "").send() {
            warn!("Unable to release the maintenance lease, it will expire: {e:?}");
        }
    }
}

pub struct Freeze<'a> {
    lease: &'a Lease,
    renewer: Option<Renewer>,
}

impl Drop for Freeze<'_> {
    fn drop(&mut self) {
        if let Some(renewer) = self.renewer.take() {
            renewer.stop();
        }
        let session = &self.lease.session;
        if let Err(e) = check_response(&mut || session.request(Method::DELETE, "/freeze").send()) {
            warn!("Unable to unfreeze, this happens when the freeze expires: {e:?}");
        }
    }
}
