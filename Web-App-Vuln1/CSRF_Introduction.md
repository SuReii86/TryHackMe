## Task 1: Introduction 
*No Flag needed*
Cross Site Request Forgery (CSRF) - this vulnerability aim to stealing session, cookies of other user and granting some benefits for their own (Transfer Money, Changing permission).

You send request from your own browser with victim's credentials you has been collected.

What we take advantage from web app to make this flaw happen?

    Web app has trust between the browser with it's server, because there are cookies that recognise each other. But attacker can manipulate that cookies if there are no secure method applied.

## Task 2: What is CSRF
![alt text](image2.png)
CSRF is a web vulnerability where an attacker tricks a users's browser into sending a request to a website where the user is already authenticated.  