# Registering the app with Google and Microsoft

Eric does this once. After that, every installer we build has working **Connect Gmail** and
**Connect Outlook** buttons. Menus move around, so a name may look a little different.

## Google

Use a Google account that will belong to the product, with two-step verification on. Make a
second project the same way for testing. Until Google verifies the app, only 100 people with
free Gmail can ever connect to one project, and the count can't be reset.

1. In [Google Cloud Console](https://console.cloud.google.com/), create a project called
   `phishing-email-analyzer`.
2. In **APIs & Services > Library**, enable the **Gmail API**.
3. In **Google Auth Platform**, fill in the app name and your contact email, and choose
   **External**.
4. Under **Data Access**, add the scope `https://www.googleapis.com/auth/gmail.modify`.
5. Under **Audience**, choose **Publish app**. In testing mode, people would have to sign in again
   every 7 days. Don't send it for verification yet, that needs the website and privacy policy.
6. Under **Clients**, create a client of type **Desktop app**. Copy the client ID and the secret
   right away, because the secret may not be shown again.

## Microsoft

Don't use your college account, because the app would belong to the college. If you have no
directory of your own, a free Azure account makes one. It asks for a card to check who you are.

1. In the [Microsoft Entra admin center](https://entra.microsoft.com/), open **App registrations**
   and choose **New registration**.
2. For the account types, pick any organizational directory **and** personal Microsoft accounts.
3. Under **Authentication**, add the platform **Mobile and desktop applications** with the address
   `http://localhost`.
4. Under **API permissions**, add these delegated Microsoft Graph permissions: `Mail.ReadWrite`,
   `offline_access`, `openid` and `profile`. Remove `User.Read`, the app doesn't use it. The
   admin's approval covers exactly what's in this list.
5. Copy the **Application (client) ID**. Don't create a secret, the app doesn't need one.

## Give them to the build

In GitHub, open the repo's **Settings > Secrets and variables > Actions** and add three
repository secrets:

| Name | Value |
|---|---|
| `GOOGLE_CLIENT_ID` | Ends with `.apps.googleusercontent.com` |
| `GOOGLE_CLIENT_SECRET` | The secret of the same client |
| `MICROSOFT_CLIENT_ID` | The Application (client) ID |

The next installer built from `main`, a preview branch or a release has them. Installers built
for a pull request never do.

They aren't passwords. Google says desktop apps can't keep secrets, and none of them opens a
mailbox without the person signing in. We keep them out of the public repo so nobody casually
copies our Google ID and uses up the 100 people.
