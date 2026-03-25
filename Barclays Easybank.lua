WebBanking {
version=0.49,
url="https://banking.easybank.de/logintransaction/firstlevel",
services= {"Barclays Easybank"},
description="Extension für Barclays Easybank"
}

local baseUrl="https://banking.easybank.de"
local loginPage="/logintransaction/firstlevel"
local loginTransactionFlow="/services/flow/LoginTransaction"
local loginFlow="/services/flow/logintransaction/firstlevel/next"
local afterLoginFlow="/call/flow/Login/AfterLogin"
local retailLandingFlow="/services/flow/RetailLanding"
local accountTransactionHistoryFlow="/services/flow/AccountTransactionHistory"
local logoutUrl="/logout"
local easyBankBic="EASYATW1"

local connection=nil
local sessionUniqueKey=nil
local xsrfToken=nil
local accountsCache=nil
local lastRetailResponse=nil
local lastInitResponse=nil
local lastAfterLoginResponse=nil
local lastCredentials={username=nil,passcode=nil}
local sessionRequestIdBase=nil

function SupportsBank(protocol, bankCode)
  return protocol==ProtocolWebBanking and bankCode=="Barclays Easybank"
end

function InitializeSession2(protocol, bankCode, step, credentials, interactive)
  if step==1 then
    local username=credentials[1]
    local passcode=credentials[2]
    if (passcode==nil or passcode=="") and credentials[3]~=nil and credentials[3]~="" then
      passcode=credentials[3]
    end
    lastCredentials.username=username
    lastCredentials.passcode=passcode
    local result=PerformLogin(username, passcode, nil)
    if result.otpRequired then
      return {title="Zwei-Faktor-Authentifizierung", label="OTP", challenge="Bitte Einmalpasswort eingeben"}
    end
    return result.error
  end
  if step==2 then
    local otp=credentials[1]
    local result=PerformLogin(lastCredentials.username, lastCredentials.passcode, otp)
    return result.error
  end
  return "Login failed"
end

function InitializeSession(protocol, bankCode, username, username2, password, username3)
  local result=PerformLogin(username, password, nil)
  if result.otpRequired then
    return "OTP erforderlich"
  end
  return result.error
end

function ListAccounts (knownAccounts)
  if accountsCache==nil then
    local retailResult=LoadRetailLanding()
    if retailResult.error~=nil then
      return retailResult.error
    end
  end
  return accountsCache
end

function RefreshAccount (account, since)
  local retailResult=LoadRetailLanding()
  if retailResult.error~=nil then
    return retailResult.error
  end
  local cached=FindAccountInCache(account)
  local balance=nil
  if cached~=nil and cached.balance~=nil then
    balance=cached.balance
  elseif cached==nil and accountsCache~=nil and #accountsCache==1 and accountsCache[1].balance~=nil then
    balance=accountsCache[1].balance
  elseif account.balance~=nil then
    balance=account.balance
  else
    balance=0
  end
  local txAccount=cached or account
  local txPayload=BuildTransactionHistoryAccount(txAccount)
  local historyResponse=nil
  if txPayload~=nil then
    historyResponse=CallJson(accountTransactionHistoryFlow, {Account=txPayload}, sessionUniqueKey, xsrfToken, baseUrl.."/retaillanding/start", 1, {["keepState"]="true", ["keepReferrer"]="true"}, sessionRequestIdBase)
  end
  local transactions=ParseTransactionsFromAccountTransactionHistory(historyResponse, txAccount, since)
  if transactions==nil then
    transactions=ParseTransactionsFromSources(txAccount, since) or {}
  end
  return {balance=balance, transactions=transactions}
end

function EndSession()
  if connection~=nil then
    pcall(function()
      connection:get(baseUrl..logoutUrl)
    end)
  end
end

function PerformLogin(username, passcode, otp)
  connection=Connection()
  connection.useragent="Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:148.0) Gecko/20100101 Firefox/148.0"
  connection.language="de-DE"
  lastInitResponse=nil
  lastAfterLoginResponse=nil

  local bootstrapResult=LoadLoginBootstrap()
  if bootstrapResult.error~=nil then
    return bootstrapResult
  end
  sessionRequestIdBase=bootstrapResult.requestIdBase or GenerateGuid()
  local uniqueKey=bootstrapResult.uniqueKey
  if uniqueKey==nil or uniqueKey=="" then
    uniqueKey=GenerateKey()
  end
  print("UniqueKey: "..tostring(uniqueKey))
  print("RequestIdBase: "..tostring(sessionRequestIdBase))
  print("XSRF (masked): "..MaskToken(xsrfToken))
  print("Cookie header (sanitized): "..SanitizeCookieHeader(connection:getCookies()))
  print("ASP.NET_SessionId (masked): "..MaskToken(ExtractCookieValue("ASP.NET_SessionId", connection:getCookies())))
  print("__RequestVerificationToken (masked): "..MaskToken(ExtractCookieValue("__RequestVerificationToken", connection:getCookies())))
  print("ARRAffinity (masked): "..MaskToken(ExtractCookieValue("ARRAffinity", connection:getCookies())))

  local initResponse=CallJson(loginTransactionFlow, {}, uniqueKey, xsrfToken, baseUrl.."/Login", 1, {["keepState"]="true", ["keepReferrer"]="false"}, sessionRequestIdBase)
  if initResponse==nil then
    return {error="Login init failed"}
  end
  lastInitResponse=initResponse

  local loginPayload={
    SkipAuthenticationItem=false,
    IsNotLoginTransaction=false,
    SelectedApprovalRule=0,
    SelectedApprovalSubRule=0,
    DisableNonStp=false,
    IsSourceFutureDated=false,
    OpenCaseAndExecuteTransaction=false,
    OpenConditionalCase=false,
    OpenCaseAndNotExecute=false,
    OTPPassword=otp or "",
    IsCaptchaRequired=true,
    DefineLater=false,
    UserName=username,
    Password=passcode,
    Passcode=passcode
  }

  print("Request-Id (step2): "..tostring(GenerateRequestId(2, sessionRequestIdBase)))
  local loginResponse, loginHeaders=CallJsonWithHeaders(loginFlow, loginPayload, uniqueKey, xsrfToken, baseUrl..loginPage, 2, nil, sessionRequestIdBase)
  SetCookiesFromHeaders(loginHeaders)
  if xsrfToken==nil or xsrfToken=="" then
    xsrfToken=ExtractCookieValue("XSRF-TOKEN", connection:getCookies())
  end
  if xsrfToken==nil or xsrfToken=="" then
    xsrfToken=ExtractCookieValueFromHeaders("XSRF-TOKEN", loginHeaders)
  end
  print("XSRF after login (masked): "..MaskToken(xsrfToken))
  if loginResponse==nil then
    return {error="Login failed"}
  end

  if IsOtpRequired(loginResponse) and otp==nil then
    return {otpRequired=true}
  end

  if not IsSuccess(loginResponse) then
    return {error=ExtractError(loginResponse) or "Login failed"}
  end

  sessionUniqueKey=ExtractSessionUniqueKey(loginResponse) or uniqueKey
  xsrfToken=ExtractCookieValue("XSRF-TOKEN", connection:getCookies()) or xsrfToken

  local afterLoginPayload={
    SkipAuthenticationItem=false,
    IsNotLoginTransaction=false,
    SelectedApprovalRule=0,
    SelectedApprovalSubRule=0,
    DisableNonStp=false,
    IsSourceFutureDated=false,
    OpenCaseAndExecuteTransaction=false,
    OpenConditionalCase=false,
    OpenCaseAndNotExecute=false,
    OTPPassword=otp or "",
    IsCaptchaRequired=true,
    DefineLater=false,
    UserName=username,
    Password=nil,
    DiscardPasswordHashCheck=false,
    CustomerType="Retail",
    UserID=0,
    NeedCaptcha=false,
    LandingPage="Dashboard"
  }

  local afterLoginResponse=CallJson(afterLoginFlow, afterLoginPayload, sessionUniqueKey, xsrfToken, baseUrl.."/logintransaction/mainpage", 3, nil, sessionRequestIdBase)
  if afterLoginResponse==nil then
    return {error="Login failed"}
  end
  lastAfterLoginResponse=afterLoginResponse

  xsrfToken=ExtractCookieValue("XSRF-TOKEN", connection:getCookies()) or xsrfToken
  local retailResult=LoadRetailLanding()
  if retailResult.error~=nil then
    return retailResult
  end
  return {error=nil}
end

function LoadRetailLanding()
  if sessionUniqueKey==nil or xsrfToken==nil then
    return {error="Session not initialized"}
  end
  local retailResponse=CallJson(retailLandingFlow, {}, sessionUniqueKey, xsrfToken, baseUrl.."/logintransaction/mainpage", 1, {["keepState"]="false", ["keepReferrer"]="false"})
  if retailResponse==nil then
    return {error="Kontoübersicht konnte nicht geladen werden"}
  end
  lastRetailResponse=retailResponse
  accountsCache=ParseAccountsFromSources()
  if accountsCache==nil or #accountsCache==0 then
    return {error="Keine Konten gefunden"}
  end
  return {error=nil}
end

function CallJson(path, payload, uniqueKey, xsrf, referer, requestStep, extraHeaders, requestIdBase)
  local headers={
    ["Accept"]="application/json, text/plain, */*",
    ["Accept-Language"]="de-DE",
    ["Accept-Encoding"]="gzip, deflate, br, zstd",
    ["Content-Type"]="application/json",
    ["X-Requested-With"]="XMLHttpRequest",
    ["Origin"]=baseUrl,
    ["Sec-GPC"]="1",
    ["Connection"]="keep-alive",
    ["pcid"]="",
    ["Request-Id"]=GenerateRequestId(requestStep, requestIdBase),
    ["Sec-Fetch-Dest"]="empty",
    ["Sec-Fetch-Mode"]="cors",
    ["Sec-Fetch-Site"]="same-origin",
    ["Priority"]="u=0",
    ["TE"]="trailers"
  }
  if uniqueKey~=nil then
    headers["UniqueKey"]=uniqueKey
  end
  if xsrf~=nil then
    headers["X-XSRF-TOKEN"]=xsrf
  end
  if referer~=nil then
    headers["Referer"]=referer
  end
  if extraHeaders~=nil then
    for key, value in pairs(extraHeaders) do
      headers[key]=value
    end
  end
  local jsonBody=EncodeJsonPayload(payload)
  local content=connection:request("POST", baseUrl..path, jsonBody, "application/json", headers)
  return JSON(content):dictionary()
end

function CallJsonWithHeaders(path, payload, uniqueKey, xsrf, referer, requestStep, extraHeaders, requestIdBase)
  local headers={
    ["Accept"]="application/json, text/plain, */*",
    ["Accept-Language"]="de-DE",
    ["Accept-Encoding"]="gzip, deflate, br, zstd",
    ["Content-Type"]="application/json",
    ["X-Requested-With"]="XMLHttpRequest",
    ["Origin"]=baseUrl,
    ["Sec-GPC"]="1",
    ["Connection"]="keep-alive",
    ["pcid"]="",
    ["Request-Id"]=GenerateRequestId(requestStep, requestIdBase),
    ["Sec-Fetch-Dest"]="empty",
    ["Sec-Fetch-Mode"]="cors",
    ["Sec-Fetch-Site"]="same-origin",
    ["Priority"]="u=0",
    ["TE"]="trailers"
  }
  if uniqueKey~=nil then
    headers["UniqueKey"]=uniqueKey
  end
  if xsrf~=nil then
    headers["X-XSRF-TOKEN"]=xsrf
  end
  if referer~=nil then
    headers["Referer"]=referer
  end
  if extraHeaders~=nil then
    for key, value in pairs(extraHeaders) do
      headers[key]=value
    end
  end

  if path==loginFlow then
    print("Login header UniqueKey: "..tostring(headers["UniqueKey"]))
    print("Login header Request-Id: "..tostring(headers["Request-Id"]))
    print("Login header X-XSRF-TOKEN (masked): "..MaskToken(headers["X-XSRF-TOKEN"]))
  end

  local jsonBody=EncodeJsonPayload(payload)
  local content, _, _, _, responseHeaders=connection:request("POST", baseUrl..path, jsonBody, "application/json", headers)
  return JSON(content):dictionary(), responseHeaders
end

function EncodeJsonPayload(payload)
  if payload==nil then
    return "{}"
  end
  if type(payload)=="table" and next(payload)==nil then
    return "{}"
  end
  return JSON():set(payload):json()
end

function GenerateRequestId(step, baseId)
  local requestStep=step or 1
  local a=baseId or GenerateGuid()
  local b=GenerateSparseGuid()
  return a.."."..tostring(requestStep).."."..b
end

function GenerateGuid()
  local template="xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx"
  local t=os.time()
  return string.gsub(template, "[xy]", function (c)
    local r=(t+MM.random(1):byte(1))%16
    t=math.floor(t/16)
    if c=="y" then
      r=(r%4)+8
    end
    return string.format("%x", r)
  end)
end

function GenerateSparseGuid()
  local b1=string.format("%02x", MM.random(1):byte(1))
  local b2=string.format("%02x", MM.random(1):byte(1))
  local b3=string.format("%02x", MM.random(1):byte(1))
  local b4=string.format("%02x", MM.random(1):byte(1))
  return b1.."000000-"..b2.."00-4000-"..b3.."00-0000"..b4.."000000"
end

function ParseAccounts(retailResponse)
  local accounts={}
  local lists=ExtractAccountLists(retailResponse)
  for _, list in ipairs(lists or {}) do
    for _, acc in ipairs(list or {}) do
      local moneyAccount=MapAccount(acc)
      if moneyAccount~=nil then
        AddAccountUnique(accounts, moneyAccount)
      end
    end
  end
  return accounts
end

function ParseAccountsFromSources()
  local accounts={}
  if lastRetailResponse~=nil then
    local strictLists=ExtractAccountListsStrict(lastRetailResponse)
    if #strictLists>0 then
      for _, list in ipairs(strictLists) do
        for _, acc in ipairs(list or {}) do
          local moneyAccount=MapAccount(acc)
          if moneyAccount~=nil then
            AddAccountUnique(accounts, moneyAccount)
          end
        end
      end
      return accounts
    end
  end
  local sources=GetResponseSources()
  for _, source in ipairs(sources) do
    local lists=ExtractAccountLists(source)
    for _, list in ipairs(lists or {}) do
      for _, acc in ipairs(list or {}) do
        local moneyAccount=MapAccount(acc)
        if moneyAccount~=nil then
          AddAccountUnique(accounts, moneyAccount)
        end
      end
    end
  end
  return accounts
end

function GetResponseSources()
  local sources={}
  if lastRetailResponse~=nil then
    table.insert(sources, lastRetailResponse)
  end
  if lastAfterLoginResponse~=nil then
    table.insert(sources, lastAfterLoginResponse)
  end
  if lastInitResponse~=nil then
    table.insert(sources, lastInitResponse)
  end
  return sources
end

function ExtractAccountList(responseItem)
  if responseItem==nil or type(responseItem)~="table" then
    return nil
  end
  if responseItem.AccountListResponse and responseItem.AccountListResponse.AccountList then
    return NormalizeAccountList(responseItem.AccountListResponse.AccountList)
  end
  if responseItem.AccountList then
    return NormalizeAccountList(responseItem.AccountList)
  end
  if responseItem.Accounts then
    return NormalizeAccountList(responseItem.Accounts)
  end
  return nil
end

function ExtractAccountLists(retailResponse)
  local lists={}
  if retailResponse==nil or type(retailResponse)~="table" then
    return lists
  end
  local initialResponses=retailResponse.Item and retailResponse.Item.InitialCallResponses or {}
  for _, entry in ipairs(initialResponses) do
    local config=entry.Config or {}
    local responseItem=entry.Response and entry.Response.Item or nil
    local list=ExtractAccountList(responseItem)
    if list==nil and config.Url~=nil then
      if string.find(config.Url, "AccountList", 1, true) or string.find(config.Url, "GetAccountList", 1, true) then
        list=ExtractAccountList(responseItem)
      end
    end
    if list~=nil then
      table.insert(lists, list)
    end
  end
  local deepLists=FindAccountListsDeep(retailResponse, 0, {})
  for _, list in ipairs(deepLists) do
    table.insert(lists, list)
  end
  if #lists==0 then
    local single=FindAccountObjectDeep(retailResponse, 0)
    if single~=nil then
      table.insert(lists, {single})
    end
  end
  return lists
end

function ExtractAccountListsStrict(retailResponse)
  local lists={}
  if retailResponse==nil or type(retailResponse)~="table" then
    return lists
  end
  local initialResponses=retailResponse.Item and retailResponse.Item.InitialCallResponses or {}
  for _, entry in ipairs(initialResponses) do
    local config=entry.Config or {}
    local url=config.Url
    if url=="DashboardProductTabDirective/GetAccountList" or (url~=nil and string.find(url, "GetAccountList", 1, true)) then
      local responseItem=entry.Response and entry.Response.Item or nil
      local list=nil
      if responseItem and responseItem.AccountListResponse and responseItem.AccountListResponse.AccountList then
        list=NormalizeAccountList(responseItem.AccountListResponse.AccountList)
      elseif responseItem and responseItem.AccountList then
        list=NormalizeAccountList(responseItem.AccountList)
      end
      if list~=nil then
        table.insert(lists, list)
      end
    end
  end
  return lists
end

function FindAccountListsDeep(obj, depth, lists)
  if obj==nil or type(obj)~="table" then
    return lists
  end
  if depth>5 then
    return lists
  end
  if IsArray(obj) and IsLikelyAccountRecord(obj[1]) then
    table.insert(lists, obj)
    return lists
  end
  local normalized=NormalizeAccountList(obj)
  if normalized~=nil and #normalized>0 then
    table.insert(lists, normalized)
    return lists
  end
  for _, v in pairs(obj) do
    if type(v)=="table" then
      FindAccountListsDeep(v, depth+1, lists)
    end
  end
  return lists
end

function FindAccountObjectDeep(obj, depth)
  if obj==nil or type(obj)~="table" then
    return nil
  end
  if depth>5 then
    return nil
  end
  if IsLikelyAccountRecord(obj) then
    return obj
  end
  for _, v in pairs(obj) do
    if type(v)=="table" then
      local found=FindAccountObjectDeep(v, depth+1)
      if found~=nil then
        return found
      end
    end
  end
  return nil
end

function IsLikelyAccountRecord(t)
  if t==nil or type(t)~="table" then
    return false
  end
  local hasId=t.IBAN~=nil or t.Iban~=nil or t.AccountNumber~=nil or t.Number~=nil or t.FullNumber~=nil or t.AccountInfo~=nil or t.AccountId~=nil or t.HostID~=nil or t.HostId~=nil or t.ID~=nil or t.Id~=nil
  local hasBalance=t.CurrentBalance~=nil or t.AvailableBalanceInLocalCurrency~=nil or t.OutstandingBalanceInLocalCurrency~=nil or t.AvailableBalance~=nil or t.Balance~=nil or t.BalanceInLocalCurrency~=nil
  local hasName=t.AccountName~=nil or t.ProductName~=nil or t.AccountNameAndNumber~=nil
  return (hasId and (hasBalance or hasName)) or (hasBalance and hasName)
end

function NormalizeAccountList(list)
  if list==nil or type(list)~="table" then
    return nil
  end
  if IsArray(list) then
    return list
  end
  local normalized={}
  for _, value in pairs(list) do
    if type(value)=="table" then
      if IsLikelyAccountRecord(value) then
        table.insert(normalized, value)
      elseif value.Account and IsLikelyAccountRecord(value.Account) then
        table.insert(normalized, value.Account)
      elseif value.AccountInfo and IsLikelyAccountRecord(value.AccountInfo) then
        table.insert(normalized, value.AccountInfo)
      end
    end
  end
  if #normalized==0 then
    return nil
  end
  return normalized
end

function AddAccountUnique(accounts, account)
  if accounts==nil or account==nil then
    return
  end
  local key=BuildAccountKey(account)
  if key==nil then
    table.insert(accounts, account)
    return
  end
  for i, existing in ipairs(accounts) do
    if BuildAccountKey(existing)==key then
      if ShouldReplaceAccount(existing, account) then
        accounts[i]=account
      end
      return
    end
  end
  table.insert(accounts, account)
end

function ShouldReplaceAccount(existing, incoming)
  if existing==nil or incoming==nil then
    return false
  end
  local existingBalance=existing.balance
  local incomingBalance=incoming.balance
  if (existingBalance==nil or existingBalance==0) and incomingBalance~=nil and incomingBalance~=0 then
    return true
  end
  if existing.raw==nil and incoming.raw~=nil then
    return true
  end
  if (existing.currency==nil or existing.currency=="") and incoming.currency~=nil and incoming.currency~="" then
    return true
  end
  return false
end

function BuildAccountKey(account)
  if account==nil then
    return nil
  end
  if account.hostId~=nil then
    return "host:"..tostring(account.hostId)
  end
  if account.iban~=nil then
    return "iban:"..tostring(account.iban)
  end
  if account.accountNumber~=nil then
    return "acc:"..tostring(account.accountNumber)
  end
  if account.name~=nil then
    return "name:"..NormalizeAccountName(account.name)
  end
  return nil
end

function MapAccount(acc)
  local accountNumber=acc.Number or acc.FullNumber or acc.AccountInfo or acc.IBAN or acc.Iban or acc.AccountNumber or acc.AccountId or acc.HostID or acc.HostId or acc.ID or acc.Id
  if accountNumber==nil or accountNumber=="" then
    accountNumber=acc.AccountName or acc.ProductName or acc.AccountNameAndNumber or acc.Name
  end
  if accountNumber==nil or accountNumber=="" then
    return nil
  end
  local name=acc.AccountName or acc.ProductName or acc.AccountNameAndNumber or accountNumber
  local balance=ExtractBalance(acc)
  local currency=ExtractCurrency(acc) or "EUR"
  local accountType=MapAccountType(acc.AccountType)
  local account={
    name=name,
    accountNumber=accountNumber,
    currency=currency,
    iban=acc.IBAN,
    bic=easyBankBic,
    type=accountType,
    balance=balance,
    hostId=acc.HostID,
    raw=acc
  }
  return account
end

function BuildTransactionHistoryAccount(account)
  if account==nil then
    return nil
  end
  if account.raw~=nil and type(account.raw)=="table" then
    return account.raw
  end
  local payload={}
  if account.accountNumber~=nil then
    payload.Number=account.accountNumber
  end
  if account.iban~=nil then
    payload.IBAN=account.iban
  end
  if account.hostId~=nil then
    payload.HostID=account.hostId
  end
  if account.name~=nil then
    payload.AccountName=account.name
  end
  return payload
end

function FindAccountInCache(account)
  if accountsCache==nil or account==nil then
    return nil
  end
  local targetName=nil
  if account.name~=nil then
    targetName=NormalizeAccountName(account.name)
  end
  if account.hostId~=nil then
    for _, a in ipairs(accountsCache) do
      if a.hostId~=nil and a.hostId==account.hostId then
        return a
      end
    end
  end
  if account.iban~=nil then
    for _, a in ipairs(accountsCache) do
      if a.iban~=nil and a.iban==account.iban then
        return a
      end
    end
  end
  if account.accountNumber~=nil then
    for _, a in ipairs(accountsCache) do
      if a.accountNumber~=nil and a.accountNumber==account.accountNumber then
        return a
      end
    end
  end
  if targetName~=nil then
    for _, a in ipairs(accountsCache) do
      if a.name~=nil and NormalizeAccountName(a.name)==targetName then
        return a
      end
    end
  end
  return nil
end

function NormalizeAccountName(value)
  if value==nil then
    return nil
  end
  local s=string.lower(tostring(value))
  s=string.gsub(s, "%s+", "")
  return s
end

function IsArray(t)
  if type(t)~="table" then
    return false
  end
  return t[1]~=nil
end

function ParseTransactionsFromSources(account, since)
  local sources=GetResponseSources()
  local transactions={}
  for _, source in ipairs(sources) do
    local list=ParseTransactionsFromRetail(source, account, since)
    for _, tx in ipairs(list or {}) do
      table.insert(transactions, tx)
    end
  end
  return transactions
end

function ParseTransactionsFromAccountTransactionHistory(historyResponse, account, since)
  if historyResponse==nil or type(historyResponse)~="table" then
    return nil
  end
  if historyResponse.Result and historyResponse.Result.IsSuccess==false then
    return nil
  end
  local item=historyResponse.Item or {}
  local list=item.Transactions or item.TransactionList or item.AccountTransactionList
  local transactions={}
  if list~=nil then
    local normalized=NormalizeTransactionList(list) or list
    for _, raw in ipairs(normalized or {}) do
      local tx=MapTransaction(raw, account)
      if tx~=nil then
        if since==nil or (tx.bookingDate~=nil and tx.bookingDate>=since) then
          table.insert(transactions, tx)
        end
      end
    end
  end
  if #transactions==0 then
    local initialResponses=item.InitialCallResponses or {}
    for _, entry in ipairs(initialResponses) do
      local responseItem=entry.Response and entry.Response.Item or nil
      local lists=ExtractTransactionListsFromResponse(responseItem)
      for _, sublist in ipairs(lists or {}) do
        for _, raw in ipairs(sublist or {}) do
          local tx=MapTransaction(raw, account)
          if tx~=nil then
            if since==nil or (tx.bookingDate~=nil and tx.bookingDate>=since) then
              table.insert(transactions, tx)
            end
          end
        end
      end
    end
  end
  return transactions
end

function ParseTransactionsFromRetail(retailResponse, account, since)
  if retailResponse==nil then
    return {}
  end
  local lists=ExtractTransactionLists(retailResponse)
  local transactions={}
  for _, list in ipairs(lists or {}) do
    for _, raw in ipairs(list or {}) do
      if account==nil or TransactionMatchesAccount(raw, account) then
        local tx=MapTransaction(raw, account)
        if tx~=nil then
          if since==nil or (tx.bookingDate~=nil and tx.bookingDate>=since) then
            table.insert(transactions, tx)
          end
        end
      end
    end
  end
  if #transactions==0 then
    for _, list in ipairs(lists or {}) do
      for _, raw in ipairs(list or {}) do
        local tx=MapTransaction(raw, account)
        if tx~=nil then
          if since==nil or (tx.bookingDate~=nil and tx.bookingDate>=since) then
            table.insert(transactions, tx)
          end
        end
      end
      if #transactions>0 then
        break
      end
    end
  end
  return transactions
end

function ExtractTransactionLists(retailResponse)
  local lists={}
  if retailResponse==nil or type(retailResponse)~="table" then
    return lists
  end
  local initialResponses=retailResponse.Item and retailResponse.Item.InitialCallResponses or {}
  for _, entry in ipairs(initialResponses) do
    local responseItem=entry.Response and entry.Response.Item or nil
    local extracted=ExtractTransactionListsFromResponse(responseItem)
    for _, list in ipairs(extracted) do
      table.insert(lists, list)
    end
  end
  if #lists==0 then
    local deepLists=FindTransactionListsDeep(retailResponse, 0, {})
    for _, list in ipairs(deepLists) do
      table.insert(lists, list)
    end
  end
  return lists
end

function ExtractTransactionListsFromResponse(responseItem)
  local lists={}
  if responseItem==nil or type(responseItem)~="table" then
    return lists
  end
  local candidates={
    "TransactionListResponse",
    "AccountTransactionListResponse",
    "AccountTransactionsResponse",
    "RecentTransactionsResponse",
    "CardTransactionsResponse",
    "CreditCardTransactionsResponse"
  }
  for _, key in ipairs(candidates) do
    local obj=responseItem[key]
    local list=ExtractListFromResponseObject(obj)
    if list~=nil then
      table.insert(lists, list)
    end
  end
  local list=ExtractListFromResponseObject(responseItem)
  if list~=nil then
    table.insert(lists, list)
  end
  return lists
end

function ExtractListFromResponseObject(obj)
  if obj==nil or type(obj)~="table" then
    return nil
  end
  local possible={
    "TransactionList",
    "Transactions",
    "Items",
    "Bookings",
    "Movements",
    "MovementList",
    "EntryList",
    "AccountTransactionList",
    "TransactionEntryList"
  }
  for _, key in ipairs(possible) do
    local list=obj[key]
    if type(list)=="table" then
      local normalized=NormalizeTransactionList(list)
      if normalized~=nil then
        return normalized
      end
    end
  end
  local normalized=NormalizeTransactionList(obj)
  if normalized~=nil then
    return normalized
  end
  return nil
end

function FindTransactionListsDeep(obj, depth, lists)
  if obj==nil or type(obj)~="table" then
    return lists
  end
  if depth>5 then
    return lists
  end
  if IsArray(obj) and IsLikelyTransactionRecord(obj[1]) then
    table.insert(lists, obj)
    return lists
  end
  local normalized=NormalizeTransactionList(obj)
  if normalized~=nil then
    table.insert(lists, normalized)
    return lists
  end
  for _, v in pairs(obj) do
    if type(v)=="table" then
      FindTransactionListsDeep(v, depth+1, lists)
    end
  end
  return lists
end

function IsLikelyTransactionRecord(t)
  if t==nil or type(t)~="table" then
    return false
  end
  local hasAmount=t.Amount~=nil or t.LocalCurrencyAmount~=nil or t.AmountInLocalCurrency~=nil or t.TransactionAmount~=nil or t.Value~=nil or t.AmountValue~=nil
  local hasDate=t.BookingDate~=nil or t.ValueDate~=nil or t.Date~=nil or t.BookDate~=nil or t.PostingDate~=nil or t.TransactionDate~=nil
  local hasText=t.Purpose~=nil or t.Description~=nil or t.Text~=nil or t.BookingText~=nil or t.MerchantName~=nil or t.CounterpartyName~=nil
  return hasAmount and (hasDate or hasText)
end

function NormalizeTransactionList(list)
  if list==nil or type(list)~="table" then
    return nil
  end
  if IsArray(list) then
    if IsLikelyTransactionRecord(list[1]) then
      return list
    end
    return nil
  end
  local normalized={}
  for _, value in pairs(list) do
    if type(value)=="table" then
      if IsLikelyTransactionRecord(value) then
        table.insert(normalized, value)
      elseif value.Transaction and IsLikelyTransactionRecord(value.Transaction) then
        table.insert(normalized, value.Transaction)
      end
    end
  end
  if #normalized==0 then
    return nil
  end
  return normalized
end

function TransactionMatchesAccount(raw, account)
  if account==nil or raw==nil or type(raw)~="table" then
    return false
  end
  if account.hostId~=nil and (raw.HostID==account.hostId or raw.HostId==account.hostId or raw.AccountHostID==account.hostId) then
    return true
  end
  if account.iban~=nil and (raw.IBAN==account.iban or raw.Iban==account.iban) then
    return true
  end
  if account.accountNumber~=nil and (raw.AccountNumber==account.accountNumber or raw.Number==account.accountNumber or raw.FullNumber==account.accountNumber) then
    return true
  end
  return false
end

function MapTransaction(raw, account)
  if raw==nil or type(raw)~="table" then
    return nil
  end
  local amount=ExtractTransactionAmount(raw)
  if amount==nil then
    return nil
  end
  local bookingDate=ParseDate(raw.BookingDate or raw.PostingDate or raw.TransactionDate or raw.EffectiveDate or raw.BookDate or raw.ValueDate or raw.Date)
  local valueDate=ParseDate(raw.ValueDate or raw.ValutaDate or raw.EffectiveDate or raw.Date)
  local currency=ExtractTransactionCurrency(raw) or (account and account.currency) or "EUR"
  local name=raw.MerchantName or raw.CounterpartyName or raw.RecipientName or raw.CreditorName or raw.DebtorName or raw.PartnerName or raw.Name
  local purpose=raw.Purpose or raw.BookingText or raw.Description or raw.Text or raw.RemittanceInformation
  if name==nil or name=="" then
    name=purpose or "Buchung"
  end
  if purpose==nil or purpose=="" then
    purpose=name
  end
  local tx={
    name=name,
    amount=amount,
    currency=currency,
    bookingDate=bookingDate,
    valueDate=valueDate,
    purpose=purpose
  }
  local id=raw.InternalID or raw.TransactionId or raw.TransactionID or raw.Id or raw.ID or raw.Reference or raw.ReferenceId
  if id~=nil and id~="" then
    tx.id=tostring(id)
  end
  return tx
end

function ExtractTransactionCurrency(raw)
  if raw.Amount and raw.Amount.Currency and raw.Amount.Currency.Code then
    return raw.Amount.Currency.Code
  end
  if raw.LocalCurrencyAmount and raw.LocalCurrencyAmount.Currency and raw.LocalCurrencyAmount.Currency.Code then
    return raw.LocalCurrencyAmount.Currency.Code
  end
  if raw.AmountInLocalCurrency and raw.AmountInLocalCurrency.Currency and raw.AmountInLocalCurrency.Currency.Code then
    return raw.AmountInLocalCurrency.Currency.Code
  end
  if raw.TransactionAmount and raw.TransactionAmount.Currency and raw.TransactionAmount.Currency.Code then
    return raw.TransactionAmount.Currency.Code
  end
  if raw.Currency and raw.Currency.Code then
    return raw.Currency.Code
  end
  if type(raw.Currency)=="string" then
    return raw.Currency
  end
  return nil
end

function ExtractTransactionAmount(raw)
  local amount=nil
  if raw.LocalCurrencyAmount and raw.LocalCurrencyAmount.Value~=nil then
    amount=raw.LocalCurrencyAmount.Value
  elseif raw.AmountInLocalCurrency and raw.AmountInLocalCurrency.Value~=nil then
    amount=raw.AmountInLocalCurrency.Value
  elseif raw.Amount and raw.Amount.Value~=nil then
    amount=raw.Amount.Value
  elseif raw.TransactionAmount and raw.TransactionAmount.Value~=nil then
    amount=raw.TransactionAmount.Value
  elseif raw.Value~=nil and type(raw.Value)=="number" then
    amount=raw.Value
  elseif raw.AmountValue~=nil and type(raw.AmountValue)=="number" then
    amount=raw.AmountValue
  elseif raw.Amount~=nil and type(raw.Amount)=="number" then
    amount=raw.Amount
  end
  if amount==nil then
    return nil
  end
  local indicator=raw.TransactionNature or raw.CreditDebitIndicator or raw.DebitCreditIndicator or raw.Direction or raw.Type
  if indicator~=nil and type(indicator)=="string" then
    local lower=string.lower(indicator)
    if string.find(lower, "debit", 1, true) or string.find(lower, "soll", 1, true) then
      amount=-math.abs(amount)
    elseif string.find(lower, "credit", 1, true) or string.find(lower, "haben", 1, true) then
      amount=math.abs(amount)
    end
  end
  if raw.IsDebit==true then
    amount=-math.abs(amount)
  elseif raw.IsCredit==true then
    amount=math.abs(amount)
  end
  return amount
end

function ParseDate(value)
  if value==nil then
    return nil
  end
  if type(value)=="number" then
    if value>1000000000000 then
      return value/1000
    end
    if value>1000000000 then
      return value
    end
    if value>=19000101 and value<=22001231 then
      local s=tostring(math.floor(value))
      local year=tonumber(string.sub(s, 1, 4))
      local month=tonumber(string.sub(s, 5, 6))
      local day=tonumber(string.sub(s, 7, 8))
      if year<1970 then
        return nil
      end
      return os.time({year=year, month=month, day=day, hour=0})
    end
    return nil
  end
  local s=tostring(value)
  local ms=string.match(s, "/Date%((%d+)%)")
  if ms~=nil then
    return tonumber(ms)/1000
  end
  local year, month, day=string.match(s, "(%d%d%d%d)%-(%d%d)%-(%d%d)")
  if year~=nil then
    local y=tonumber(year)
    if y<1970 then
      return nil
    end
    return os.time({year=y, month=tonumber(month), day=tonumber(day), hour=0})
  end
  return nil
end

function ExtractBalance(acc)
  local balance=nil
  if acc.AccountType=="Loan" and acc.OutstandingBalanceInLocalCurrency and acc.OutstandingBalanceInLocalCurrency.Value~=nil then
    balance=acc.OutstandingBalanceInLocalCurrency.Value
  elseif acc.AccountType=="Loan" and acc.OutstandingBalanceInLocalCurrency and acc.OutstandingBalanceInLocalCurrency.Amount and acc.OutstandingBalanceInLocalCurrency.Amount.Value~=nil then
    balance=acc.OutstandingBalanceInLocalCurrency.Amount.Value
  end
  if acc.CurrentBalance and acc.CurrentBalance.Value~=nil then
    balance=acc.CurrentBalance.Value
  elseif acc.CurrentBalance and acc.CurrentBalance.Amount and acc.CurrentBalance.Amount.Value~=nil then
    balance=acc.CurrentBalance.Amount.Value
  elseif acc.Balance and acc.Balance.Value~=nil then
    balance=acc.Balance.Value
  elseif acc.Balance and acc.Balance.Amount and acc.Balance.Amount.Value~=nil then
    balance=acc.Balance.Amount.Value
  elseif acc.BalanceInLocalCurrency and acc.BalanceInLocalCurrency.Value~=nil then
    balance=acc.BalanceInLocalCurrency.Value
  elseif acc.AvailableBalance and acc.AvailableBalance.Value~=nil then
    balance=acc.AvailableBalance.Value
  elseif acc.AvailableBalance and acc.AvailableBalance.Amount and acc.AvailableBalance.Amount.Value~=nil then
    balance=acc.AvailableBalance.Amount.Value
  elseif acc.AvailableBalanceInLocalCurrency and acc.AvailableBalanceInLocalCurrency.Value~=nil then
    balance=acc.AvailableBalanceInLocalCurrency.Value
  elseif acc.OutstandingBalanceInLocalCurrency and acc.OutstandingBalanceInLocalCurrency.Value~=nil then
    balance=acc.OutstandingBalanceInLocalCurrency.Value
  elseif acc.Balance~=nil and type(acc.Balance)=="number" then
    balance=acc.Balance
  end
  if (balance==nil or balance==0) and acc.OutstandingBalanceInLocalCurrency and acc.OutstandingBalanceInLocalCurrency.Value~=nil and acc.OutstandingBalanceInLocalCurrency.Value~=0 then
    balance=acc.OutstandingBalanceInLocalCurrency.Value
  end
  if balance==nil then
    balance=0
  end
  return balance
end

function ExtractCurrency(acc)
  local currency=nil
  if acc.CurrentBalance and acc.CurrentBalance.Currency and acc.CurrentBalance.Currency.Code then
    currency=acc.CurrentBalance.Currency.Code
  elseif acc.CurrentBalance and acc.CurrentBalance.CurrencyCode then
    currency=acc.CurrentBalance.CurrencyCode
  elseif acc.Balance and acc.Balance.Currency and acc.Balance.Currency.Code then
    currency=acc.Balance.Currency.Code
  elseif acc.Balance and acc.Balance.CurrencyCode then
    currency=acc.Balance.CurrencyCode
  elseif acc.AvailableBalance and acc.AvailableBalance.Currency and acc.AvailableBalance.Currency.Code then
    currency=acc.AvailableBalance.Currency.Code
  elseif acc.AvailableBalance and acc.AvailableBalance.CurrencyCode then
    currency=acc.AvailableBalance.CurrencyCode
  elseif acc.AvailableBalanceInLocalCurrency and acc.AvailableBalanceInLocalCurrency.Currency and acc.AvailableBalanceInLocalCurrency.Currency.Code then
    currency=acc.AvailableBalanceInLocalCurrency.Currency.Code
  elseif acc.BalanceInLocalCurrency and acc.BalanceInLocalCurrency.Currency and acc.BalanceInLocalCurrency.Currency.Code then
    currency=acc.BalanceInLocalCurrency.Currency.Code
  elseif acc.OutstandingBalanceInLocalCurrency and acc.OutstandingBalanceInLocalCurrency.Currency and acc.OutstandingBalanceInLocalCurrency.Currency.Code then
    currency=acc.OutstandingBalanceInLocalCurrency.Currency.Code
  elseif acc.Currency and acc.Currency.Code then
    currency=acc.Currency.Code
  elseif type(acc.Currency)=="string" then
    currency=acc.Currency
  end
  return currency
end

function MapAccountType(typeName)
  if typeName=="Loan" then
    return AccountTypeLoan
  end
  if typeName=="CreditCard" or typeName=="Card" then
    return AccountTypeCreditCard
  end
  if typeName=="Savings" then
    return AccountTypeSavings
  end
  if typeName=="CurrentAccount" or typeName=="Giro" then
    return AccountTypeGiro
  end
  return AccountTypeOther
end

function ExtractCookieValue(name, cookies)
  if cookies==nil then
    return nil
  end
  local value=ExtractCookieValueStrict(name, cookies)
  if value~=nil then
    return value
  end
  local escapedName=string.gsub(name, "([^%w])", "%%%1")
  local pattern=escapedName.."=([^;]+)"
  return string.match(cookies, pattern)
end

function ExtractCookieValueStrict(name, cookies)
  if cookies==nil then
    return nil
  end
  for part in string.gmatch(cookies, "([^;]+)") do
    local trimmed=string.gsub(part, "^%s+", "")
    trimmed=string.gsub(trimmed, "%s+$", "")
    local eq=string.find(trimmed, "=", 1, true)
    if eq~=nil then
      local key=string.sub(trimmed, 1, eq-1)
      local value=string.sub(trimmed, eq+1)
      if key==name then
        value=string.gsub(value, "^%s+", "")
        value=string.gsub(value, "%s+$", "")
        value=string.gsub(value, "^\"(.*)\"$", "%1")
        if value=="" then
          return nil
        end
        return value
      end
    end
  end
  return nil
end

function ExtractCookieValueFromHeaders(name, headers)
  if headers==nil then
    return nil
  end
  if headers[1] and headers[1].name then
    for _, header in ipairs(headers) do
      if header.name~=nil and string.lower(header.name)=="set-cookie" then
        local match=ExtractCookieValue(name, header.value or "")
        if match~=nil and match~="" then
          return match
        end
      end
    end
  end
  local setCookie=headers["set-cookie"] or headers["Set-Cookie"]
  if setCookie==nil then
    return nil
  end
  if type(setCookie)=="table" then
    for _, cookieValue in ipairs(setCookie) do
      local match=ExtractCookieValue(name, cookieValue)
      if match~=nil and match~="" then
        return match
      end
    end
    return nil
  end
  return ExtractCookieValue(name, setCookie)
end

function SetCookiesFromHeaders(headers)
  if headers==nil then
    return
  end
  if headers[1] and headers[1].name then
    for _, header in ipairs(headers) do
      if header.name~=nil and string.lower(header.name)=="set-cookie" then
        if header.value~=nil and header.value~="" then
          connection:setCookie(header.value)
        end
      end
    end
    return
  end
  local setCookie=headers["set-cookie"] or headers["Set-Cookie"]
  if setCookie==nil then
    return
  end
  if type(setCookie)=="table" then
    for _, cookieValue in ipairs(setCookie) do
      if cookieValue~=nil and cookieValue~="" then
        connection:setCookie(cookieValue)
      end
    end
    return
  end
  if setCookie~=nil and setCookie~="" then
    connection:setCookie(setCookie)
  end
end

function LoadLoginBootstrap()
  local requestHeaders={
    ["Accept"]="text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    ["Cache-Control"]="no-cache",
    ["Pragma"]="no-cache",
    ["Upgrade-Insecure-Requests"]="1",
    ["Sec-Fetch-Dest"]="document",
    ["Sec-Fetch-Mode"]="navigate",
    ["Sec-Fetch-Site"]="same-origin"
  }

  local _, _, _, _, rootHeaders=connection:request("GET", baseUrl.."/", nil, nil, requestHeaders)
  SetCookiesFromHeaders(rootHeaders)
  EnsureTrackingCookies()
  print("Cookies after GET /: "..CookieNames(connection:getCookies()))
  xsrfToken=ExtractCookieValue("XSRF-TOKEN", connection:getCookies())
  if xsrfToken==nil or xsrfToken=="" then
    xsrfToken=ExtractCookieValueFromHeaders("XSRF-TOKEN", rootHeaders)
  end

  local content, charset, _, _, headers=connection:request("GET", baseUrl..loginPage, nil, nil, requestHeaders)
  SetCookiesFromHeaders(headers)
  EnsureTrackingCookies()
  print("Cookies after GET "..loginPage..": "..CookieNames(connection:getCookies()))
  local loginHtml=HTML(content, charset)
  if xsrfToken==nil or xsrfToken=="" then
    xsrfToken=ExtractCookieValue("XSRF-TOKEN", connection:getCookies())
  end
  if xsrfToken==nil or xsrfToken=="" then
    xsrfToken=ExtractCookieValueFromHeaders("XSRF-TOKEN", headers)
  end
  local loginHtmlText=loginHtml:html()
  local uniqueKey=ExtractUniqueKey(loginHtmlText)
  local requestIdBase=ExtractRequestId(loginHtmlText)

  if uniqueKey==nil or uniqueKey=="" then
    local loginContent, loginCharset, _, _, loginHeaders=connection:request("GET", baseUrl.."/Login", nil, nil, requestHeaders)
    SetCookiesFromHeaders(loginHeaders)
    EnsureTrackingCookies()
    print("Cookies after GET /Login: "..CookieNames(connection:getCookies()))
    local loginPageHtml=HTML(loginContent, loginCharset)
    local loginPageHtmlText=loginPageHtml:html()
    uniqueKey=ExtractUniqueKey(loginPageHtmlText)
    if requestIdBase==nil or requestIdBase=="" then
      requestIdBase=ExtractRequestId(loginPageHtmlText)
    end
    if xsrfToken==nil or xsrfToken=="" then
      xsrfToken=ExtractCookieValue("XSRF-TOKEN", connection:getCookies())
    end
    if xsrfToken==nil or xsrfToken=="" then
      xsrfToken=ExtractCookieValueFromHeaders("XSRF-TOKEN", loginHeaders)
    end
  end

  if xsrfToken==nil or xsrfToken=="" then
    local _, _, _, _, finalHeaders=connection:request("GET", baseUrl..loginPage, nil, nil, requestHeaders)
    SetCookiesFromHeaders(finalHeaders)
    EnsureTrackingCookies()
    print("Cookies after retry GET "..loginPage..": "..CookieNames(connection:getCookies()))
    xsrfToken=ExtractCookieValue("XSRF-TOKEN", connection:getCookies())
    if xsrfToken==nil or xsrfToken=="" then
      xsrfToken=ExtractCookieValueFromHeaders("XSRF-TOKEN", finalHeaders)
    end
  end

  return {error=nil, uniqueKey=uniqueKey, requestIdBase=requestIdBase}
end

function ExtractUniqueKey(html)
  if html==nil then
    return nil
  end
  local key=string.match(html, "UniqueKey%s*=%s*'([%w%-]+)'")
  if key==nil then
    key=string.match(html, "UniqueKey\":\"([%w%-]+)\"")
  end
  return key
end

function ExtractRequestId(html)
  if html==nil then
    return nil
  end
  local requestId=string.match(html, "RequestID%s*=%s*'([%w%-]+)'")
  if requestId==nil then
    requestId=string.match(html, "RequestID\"%s*:%s*\"([%w%-]+)\"")
  end
  if requestId==nil then
    requestId=string.match(html, "RequestID%s*=%s*\"([%w%-]+)\"")
  end
  return requestId
end

function CookieNames(cookieHeader)
  if cookieHeader==nil then
    return ""
  end
  local names={}
  for part in string.gmatch(cookieHeader, "([^;]+)") do
    local name=string.match(part, "^%s*([^=]+)")
    if name~=nil and name~="" then
      table.insert(names, name)
    end
  end
  return table.concat(names, ", ")
end

function MaskToken(token)
  if token==nil then
    return "nil"
  end
  local s=tostring(token)
  if s=="" then
    return "\"\""
  end
  if #s<=12 then
    return s
  end
  return string.sub(s, 1, 6).."..."..string.sub(s, #s-3, #s).." ("..tostring(#s)..")"
end

function SanitizeCookieHeader(cookieHeader)
  if cookieHeader==nil then
    return "nil"
  end
  local sanitized={}
  for part in string.gmatch(cookieHeader, "([^;]+)") do
    local trimmed=string.gsub(part, "^%s+", "")
    trimmed=string.gsub(trimmed, "%s+$", "")
    local eq=string.find(trimmed, "=", 1, true)
    if eq~=nil then
      local key=string.sub(trimmed, 1, eq-1)
      table.insert(sanitized, key.."=***")
    else
      table.insert(sanitized, trimmed)
    end
  end
  return table.concat(sanitized, "; ")
end

function EnsureTrackingCookies()
  local nowMs=math.floor(MM.time()*1000)
  if ExtractCookieValue("perf", connection:getCookies())==nil then
    connection:setCookie("perf=3460; path=/")
  end
  if ExtractCookieValue("AMCV_14CF22CE52782FEA0A490D4D@AdobeOrg", connection:getCookies())==nil then
    local amcv="179643557|MCIDTS|20535|MCMID|"..tostring(nowMs).."|MCOPTOUT-"..tostring(nowMs+1200000).."s|NONE|vVersion|5.5.0"
    connection:setCookie("AMCV_14CF22CE52782FEA0A490D4D@AdobeOrg="..amcv.."; path=/")
  end
  if ExtractCookieValue("AMCVS_14CF22CE52782FEA0A490D4D@AdobeOrg", connection:getCookies())==nil then
    connection:setCookie("AMCVS_14CF22CE52782FEA0A490D4D@AdobeOrg=1; path=/")
  end
  if ExtractCookieValue("ai_user", connection:getCookies())==nil then
    connection:setCookie("ai_user="..GenerateGuid().."|"..tostring(nowMs).."; path=/")
  end
  if ExtractCookieValue("ai_session", connection:getCookies())==nil then
    connection:setCookie("ai_session="..GenerateGuid().."|"..tostring(nowMs).."|"..tostring(nowMs+300000).."; path=/")
  end
  if ExtractCookieValue("ab.storage.deviceId.a08268f0-bde1-4880-8e36-94bb1de1e934", connection:getCookies())==nil then
    connection:setCookie("ab.storage.deviceId.a08268f0-bde1-4880-8e36-94bb1de1e934=g:"..GenerateGuid().."|e:undefined|c:"..tostring(nowMs).."|l:"..tostring(nowMs).."; path=/")
  end
  if ExtractCookieValue("ab.storage.userId.a08268f0-bde1-4880-8e36-94bb1de1e934", connection:getCookies())==nil then
    connection:setCookie("ab.storage.userId.a08268f0-bde1-4880-8e36-94bb1de1e934=g:"..GenerateGuid().."|e:undefined|c:"..tostring(nowMs).."|l:"..tostring(nowMs).."; path=/")
  end
  if ExtractCookieValue("ab.storage.sessionId.a08268f0-bde1-4880-8e36-94bb1de1e934", connection:getCookies())==nil then
    connection:setCookie("ab.storage.sessionId.a08268f0-bde1-4880-8e36-94bb1de1e934=g:"..GenerateGuid().."|e:"..tostring(nowMs+1800000).."|c:"..tostring(nowMs).."|l:"..tostring(nowMs).."; path=/")
  end
end

function GenerateKey()
  local bytes=MM.random(16)
  return string.gsub(MM.base64(bytes), "[^%w%-]", "")
end

function IsSuccess(response)
  if response.Result and response.Result.IsSuccess==true then
    return true
  end
  if response.Item and response.Item.Result and response.Item.Result.IsSuccess==true then
    return true
  end
  return false
end

function ExtractError(response)
  if response.Result and response.Result.Messages then
    local msgs=response.Result.Messages
    if msgs[1] and msgs[1].Message then
      return msgs[1].Message
    end
  end
  return nil
end

function IsOtpRequired(response)
  local nextFlow=response.Item and response.Item.Response and response.Item.Response.NextFlowItemType or nil
  if nextFlow~=nil and nextFlow~="SuccessfulAuthentication" then
    return true
  end
  local otpReason=response.Item and response.Item.Response and response.Item.Response.OTPRequirementReason or nil
  if otpReason~=nil and otpReason~="" and otpReason~="Undefined" then
    return true
  end
  return false
end

function ExtractSessionUniqueKey(response)
  local key=response.Item and response.Item.Response and response.Item.Response.UniqueKey or nil
  if key==nil then
    key=response.Item and response.Item.TransactionHeader and response.Item.TransactionHeader.UniqueKey or nil
  end
  return key
end
