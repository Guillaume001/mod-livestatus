.. image:: https://github.com/shinken-monitoring/mod-livestatus/actions/workflows/ci.yml/badge.svg
  :target: https://github.com/shinken-monitoring/mod-livestatus/actions/workflows/ci.yml
.. _livestatus_shinken:

=======================
Shinken Livestatus API 
=======================


Overview 
=========


  * Jump back to :ref:`Getting Started <gettingstarted/index>`
  * Jump back to :ref:`Livestatus module configuration <the_broker_modules>`


What is it 
-----------


Livestatus API is the modern method of interacting with Shinken and Nagios based systems alike.

Originally developed for Nagios, MK Livetstatus, was re-implemented in Python for use with Shinken by professional developers. The access methods and query languages are the same.


.. image:: /_static/images/livestatus_-_network_communications.png
   :scale: 90 %


Why use it 
-----------


It is fast.

It is network based using TCP.

It is standard for all Nagios and Shinken monitoring systems.

It uses in-memory structures for status data

It uses a back-end database for historical reporting

It uses an SQL based query language

It has a host of powerful nuts and bolts features (authentication, caching, connection persistence, multiple object methods (JSON, Python)).


What can I do with it? 
-----------------------


All programs and scripts use (or should use) this method to :

  * Obtain the current state of hosts and services
  * Obtain the current configuration related to hosts and services
  * Send administrative commands (downtimes, comments, forcing checks)
  * Filter information to display
  * Obtain basic reports and event statistics

Shinken being a modern re-implementation of Nagios has additional features that are available in addition to the standard Livestatus API.

Shinken Livestatus API unique features can :
  * Obtain Business Impact information
  * Obtain intelligent dependency status hosts or services (combines dependency and parent information)
  * Obtain Business Process states (same syntax as standard host and service queries)


How does it work 
=================


Livestatus uses a powerful SQL-like query language. The standard methods and parameters are defined at :

   `MK Livestatus reference methods and query language definition`_
  
Full list of Shinken Livestatus API methods:

`Shinken mapping.py methods`_


What software uses Livestatus to interact with Shinken 
=======================================================


Well known Web frontends
  * MK Multisite
  * Thruk
  * NagVis
  * Splunk for Nagios

Mobile Web frontends
  * get list

Scripts
  * Downtime management scripts
  * Debug scripts


Installing Livestatus 
----------------------


Have you installed the required packages to use the Livestatus module? You can look at the requirement section of the :ref:`10 minute installation guide <gettingstarted/installations/shinken-installation>` for the :ref:`requirement lists <gettingstarted/installations/shinken-installation#requirements>`.


How to enable Livestatus 
-------------------------


Very simple, jump to the :ref:`Shinken Broker configuration <the_broker_modules>` section to enable it.


Security: deploying external commands (COMMAND lines) safely 
-------------------------------------------------------------


COMMAND lines (downtimes, comments, check forcing...) are administrative
actions. They are **disabled by default** (``allow_commands 0``). When you
enable them (``allow_commands 1``), remember:

* The ``AuthUser`` header is **self-declared and is NOT an
  authentication**: any client that reaches the port and matches
  ``allowed_hosts`` can declare any contact name. The daemon-side
  ``enforce_command_authorization`` only checks the rights of the
  *declared* contact.
* The real access boundary is ``allowed_hosts`` (exact client IPs) and
  the unix socket permissions (0660). Keep ``host`` on ``127.0.0.1``
  whenever possible and restrict ``allowed_hosts`` to your trusted
  frontends only.
* For **real authentication**, put an authenticating reverse-proxy in
  front of livestatus (e.g. Apache/nginx with SSO/LDAP) that injects the
  trusted ``AuthUser`` header after authenticating the user, and let
  only the proxy IP in ``allowed_hosts``.
* Every accepted COMMAND is audit-logged (``[Livestatus Audit]``) with
  its declared author, the client address and the full command line;
  the arbiter also logs EXTERNAL COMMAND / REFUSED lines when
  ``log_external_commands`` is enabled. Monitor these logs.
* ``default_command_author`` attributes commands sent without an
  AuthUser header (Thruk never sends one) to a named contact -- only
  configure it for clients you fully trust (loopback frontend, local
  unix socket).
* **Real command authentication (opt-in)**: set ``require_command_secret 1``
  to demand the inter-daemon shared secret in every COMMAND request.
  The client must add an ``X-Shinken-Token: <token>`` line to its
  query; the token is read from the same file as the inter-daemon HTTP
  authentication (``/etc/shinken/shared_secret`` by default, override
  with ``command_secret_file`` or the ``SHINKEN_SHARED_SECRET_FILE``
  environment variable) and is **verified** (constant-time comparison),
  unlike the self-declared AuthUser. A missing or wrong token is
  refused (403) with a WARNING carrying the client address; if no
  secret could be loaded, ALL commands are refused (fail-closed).
  Default is ``0`` because frontends like Thruk (up to 3.34) cannot
  send the token -- enable it only for clients you control (scripts,
  API consumers). Example::

      define module {
          module_name             livestatus
          module_type             livestatus
          host                    127.0.0.1
          port                    50000
          allow_commands          1
          allowed_hosts           127.0.0.1
          require_command_secret  1
          # command_secret_file   /etc/shinken/shared_secret
      }

      # client side (raw LQL over TCP 50000):
      #   COMMAND [ts] SCHEDULE_HOST_CHECK;myhost;ts
      #   X-Shinken-Token: <content of /etc/shinken/shared_secret>

.. _Shinken mapping.py methods: https://github.com/shinken-monitoring/mod-livestatus/blob/master/module/mapping.py
.. _MK Livestatus reference methods and query language definition: http://mathias-kettner.de/checkmk_livestatus.html
