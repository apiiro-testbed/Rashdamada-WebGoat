var dataFetched = false;

// Safely render the server-side employee-table response without invoking the
// HTML parser on attacker-controllable input. Only a small whitelist of
// structural elements is reproduced; the visible cell contents become text
// nodes so that any markup is rendered inert.
function appendSanitizedTable(parent, htmlString) {
	var ALLOWED_TAGS = {
		TABLE: true, THEAD: true, TBODY: true, TFOOT: true,
		TR: true, TD: true, TH: true
	};

	var parsed;
	try {
		parsed = new DOMParser().parseFromString(
			"<!doctype html><html><body>" + String(htmlString) + "</body></html>",
			"text/html"
		);
	} catch (e) {
		// If parsing fails just render the response as plain text.
		parent.appendChild(document.createTextNode(String(htmlString)));
		return;
	}

	function cloneSanitized(node) {
		if (node.nodeType === 3 /* TEXT_NODE */) {
			return document.createTextNode(node.nodeValue);
		}
		if (node.nodeType !== 1 /* ELEMENT_NODE */) {
			return null;
		}
		var tagName = node.tagName ? node.tagName.toUpperCase() : "";
		if (!ALLOWED_TAGS[tagName]) {
			// Element is not on the whitelist — keep its text content only.
			return document.createTextNode(node.textContent || "");
		}
		var safeEl = document.createElement(tagName.toLowerCase());
		// Only the `id` attribute is needed (selectUser reads it via
		// getElementById) and only when it looks like a simple identifier.
		var idAttr = node.getAttribute && node.getAttribute("id");
		if (idAttr && /^[A-Za-z0-9_\-]+$/.test(idAttr)) {
			safeEl.setAttribute("id", idAttr);
		}
		for (var i = 0; i < node.childNodes.length; i++) {
			var child = cloneSanitized(node.childNodes[i]);
			if (child) {
				safeEl.appendChild(child);
			}
		}
		return safeEl;
	}

	var body = parsed && parsed.body;
	if (!body) {
		parent.appendChild(document.createTextNode(String(htmlString)));
		return;
	}
	for (var j = 0; j < body.childNodes.length; j++) {
		var sanitized = cloneSanitized(body.childNodes[j]);
		if (sanitized) {
			parent.appendChild(sanitized);
		}
	}
}

function selectUser(){

		var newEmployeeID = document.getElementById("UserSelect").options[document.getElementById("UserSelect").selectedIndex].value;

	    if (navigator.userAgent.indexOf("MSIE ") == -1)
    {
			document.getElementById("employeeRecord").innerHTML = document.getElementById(newEmployeeID).innerHTML;
    }
    else
    {
    		//IE is a buggy ....

		var TR = document.createElement("tr");
    	var TD0 = document.createElement("td");
    	var TD1 = document.createElement("td");
    	var TD2 = document.createElement("td");
    	var TD3 = document.createElement("td");
    	var TD4 = document.createElement("td");
    	
    	var text0 = document.createTextNode(document.getElementById(newEmployeeID).childNodes[0].firstChild.nodeValue);
    	var text1 = document.createTextNode(document.getElementById(newEmployeeID).childNodes[1].firstChild.nodeValue);
    	var text2 = document.createTextNode(document.getElementById(newEmployeeID).childNodes[2].firstChild.nodeValue);
    	var text3 = document.createTextNode(document.getElementById(newEmployeeID).childNodes[3].firstChild.nodeValue);
    	var text4 = document.createTextNode(document.getElementById(newEmployeeID).childNodes[4].firstChild.nodeValue);

    	TD0.appendChild(text0);
    	TD1.appendChild(text1);
    	TD2.appendChild(text2);
    	TD3.appendChild(text3);
    	TD4.appendChild(text4);
    	
    	TR.appendChild(TD0);
    	TR.appendChild(TD1);
    	TR.appendChild(TD2);
    	TR.appendChild(TD3);
    	TR.appendChild(TD4);
    	
    	document.getElementById("employeeRecord").appendChild(TR);    	
    }   
    
}


function fetchUserData(){
	if(!dataFetched){
		dataFetched = true;		
		ajaxFunction(document.getElementById("userID").value);
	}
}





function ajaxFunction(userId)
  {
         
	var xmlHttp;
  try
    {

    // Firefox, Opera 8.0+, Safari
    xmlHttp=new XMLHttpRequest();

    }
  catch (e)
    {
 
    // Internet Explorer
    try
      {
      xmlHttp=new ActiveXObject("Msxml2.XMLHTTP");
      }
    catch (e)
      {
      try
        {
       
        xmlHttp=new ActiveXObject("Microsoft.XMLHTTP");
        }
      catch (e)
        {
        alert("Your browser does not support AJAX!");
        return false;
        }
      }
    }
    xmlHttp.onreadystatechange=function()
      {
      var result = xmlHttp.responseText;

      if(xmlHttp.readyState==4)
        {
        	//We need to do this because IE is buggy
        	var newdiv = document.createElement("div");
        	// Mitigate XSS (CWE-79): the server response may reflect attacker-controlled
        	// data (the userId parameter). Instead of assigning the raw HTML to
        	// innerHTML — which would execute inline event handlers and other
        	// active content — parse the response into a detached document and
        	// rebuild only a strict whitelist of structural elements (table/tr/td/
        	// th/tbody/thead) using text nodes. This preserves the intended
        	// table-of-employees layout while neutralising any script, attribute
        	// or markup that an attacker could inject through the JSP endpoint.
        	appendSanitizedTable(newdiv, result);
        	var container = document.getElementById("hiddenEmployeeRecords");
        	container.appendChild(newdiv);
        }
      }
    xmlHttp.open("GET","lessons/Ajax/clientSideFiltering.jsp?userId=" + userId,true);
    xmlHttp.send(null);
  }